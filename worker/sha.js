/* 股東協議（v6）：從 GAS 搬到新主機。這段程式跟 GAS 的 gas-1.008 股東協議部分是同一份，
   改成讀寫 D1（SHADB）：sha_kv＝原本的「股東協議」工作表、sha_prop＝原本的指令碼屬性（加密個資、金鑰、檔案密碼…）。
   推播用 Worker 密鑰 TG_BOT_TOKEN、LINE_MSG_TOKEN。檔案在 KV（SHA）。 */
import { createHash, createHmac } from 'node:crypto';
let CTX = null;
var TZ = 'Asia/Taipei', ADMIN_ROLES = { owner: '老闆', manager: '主管' }, Logger = { log() {} };
function prop_(k) { return k === 'CF_LIFF' ? (CTX.env.LIFF_ID || '') : ''; }
function safeParse_(s) { try { return JSON.parse(s || '{}'); } catch (e) { return {}; } }
function members_() { return CTX.M; }
function adminOf_(m) { return m && (m.admin || (m.role === 'owner' ? 'owner' : '')) || ''; }
function isKiosk_(u) { var m = CTX.M[u]; return !!(m && m.kiosk); }
function tcAt_(m) { return (m && m.tc) || ''; }
function tgMap_() { return CTX.TG; }
function bcastTo_() { return Object.keys(CTX.M).filter(function (u) { return adminOf_(CTX.M[u]) === 'manager'; }); }
function tgSend_(tid, text, kind, who, btn) { CTX.out.push({ tg: tid, text: text, btn: btn }); return true; }
function linePush_(to, text, kind, who, obj) { if (CTX.FR[to] === 0) return { sent: false, why: 'nofriend' }; CTX.out.push({ line: to, text: text, obj: obj }); return { sent: true }; }
function mgrTg_(title, body) { bcastTo_().forEach(function (u) { if (CTX.TG[u]) tgSend_(CTX.TG[u], title + '\n' + body); }); return 1; }
function frOne_(u) { return CTX.FR[u] === undefined ? 1 : CTX.FR[u]; }
var PropertiesService = { getScriptProperties: function () { return {
  getProperty: function (k) { return CTX.P[k] == null ? null : CTX.P[k]; }, setProperty: function (k, v) { CTX.P[k] = String(v); CTX.pd.add(k); },
  deleteProperty: function (k) { delete CTX.P[k]; CTX.pd.add(k); }, getProperties: function () { return Object.assign({}, CTX.P); } }; } };
var CacheService = { getScriptCache: function () { return {
  get: function (k) { var x = CTX.C[k]; return x && x.exp > Date.now() ? x.v : null; }, put: function (k, v, ttl) { CTX.C[k] = { v: String(v), exp: Date.now() + (ttl || 600) * 1000 }; CTX.cd.add(k); },
  remove: function (k) { delete CTX.C[k]; CTX.cd.add(k); } }; } };
var Utilities = {
  DigestAlgorithm: { SHA_256: 'sha256' }, Charset: { UTF_8: 'utf8' },
  formatDate: function (d, tz, f) { var x = new Date(+d + 8 * 3600e3), p = function (n) { return String(n).padStart(2, '0'); }, Y = x.getUTCFullYear(), M = p(x.getUTCMonth() + 1), D = p(x.getUTCDate()), h = x.getUTCHours(), mi = p(x.getUTCMinutes());
    if (f === 'MMdd') return M + D; if (f === 'H') return String(h); if (f === 'yyyy-MM-dd') return Y + '-' + M + '-' + D; if (f === 'yyyy/MM/dd HH:mm') return Y + '/' + M + '/' + D + ' ' + p(h) + ':' + mi; return Y + '-' + M + '-' + D + ' ' + p(h) + ':' + mi; },
  getUuid: function () { return crypto.randomUUID(); },
  computeDigest: function (a, s) { return Array.from(createHash('sha256').update(String(s), 'utf8').digest()).map(function (x) { return x > 127 ? x - 256 : x; }); },
  computeHmacSha256Signature: function (v, k) { return Array.from(createHmac('sha256', k).update(String(v), 'utf8').digest()).map(function (x) { return x > 127 ? x - 256 : x; }); }
};
function shaSheet_() { return null; }
function shaAll_() { return CTX.A; }
function shaPut_(sh, A, k, v) { var js = JSON.stringify(v); if (js.length > 900000) throw new Error('內容太長，請精簡一點'); CTX.A[k] = { v: v }; if (A && A !== CTX.A) A[k] = { v: v }; CTX.kd.add(k); }
function shaGone_(ids) { ids.forEach(function (x) { CTX.del.push(x); }); }
var SHA_HEAD = ['鍵', '內容', '更新時間'], SHA_INV_MS = 3600000;



function shaGet_(A, k, d) { return A[k] && A[k].v != null && typeof A[k].v === 'object' && Object.keys(A[k].v).length ? A[k].v : d; }
function shaStr_(v, n) { return String(v == null ? '' : v).replace(/\r/g, '').slice(0, n || 2000); }
/* ---------- gas-1.006 合約書 PDF 與防竄改驗證 ----------
   每次匯出：文件編號（SLV-MMdd-XXXX）、各頁指紋、內容指紋（SHA-256）、驗證碼（主機金鑰 SHA_SIG 簽的 HMAC）。
   只記在「股東協議」的 pdfs（編號、版次、匯出人、時間、指紋、驗證碼），不存合約內容。轉成 PDF 後不留檔。 */
var SHA_PDF_W = 40, SHA_PDF_N = 28, SHA_PDF_HEAD = '股東協議書', SHA_PDF_MARK = '部份遮擋版本・非正式文件';
function shaHex_(b) { return b.map(function (x) { return ('0' + (x & 255).toString(16)).slice(-2); }).join(''); }
function shaSha_(s) { return shaHex_(Utilities.computeDigest(Utilities.DigestAlgorithm.SHA_256, s, Utilities.Charset.UTF_8)); }
function shaNorm_(s) { return String(s || '').replace(/[\s\u3000]/g, ''); }   // 指紋只算文字，不管空白、換行（PDF 取出文字時空白會變）
function shaSigKey_() { var P = PropertiesService.getScriptProperties(), k = P.getProperty('SHA_SIG'); if (!k) { k = Utilities.getUuid() + Utilities.getUuid(); P.setProperty('SHA_SIG', k); } return k; }
function shaCode_(id, kind, h) { var b = Utilities.computeHmacSha256Signature(id + '|' + kind + '|' + h, shaSigKey_()), A = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789', s = '';
  for (var i = 0; i < 8; i++) s += A.charAt((b[i] & 255) % 32); return s.slice(0, 4) + '-' + s.slice(4); }
function shaNewId_(P) { var A = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789', id; do { id = 'SLV-' + Utilities.formatDate(new Date(), TZ, 'MMdd') + '-'; for (var i = 0; i < 4; i++) id += A.charAt(Math.floor(Math.random() * 32)); } while (P[id]); return id; }
function shaWrap_(t) { var out = []; String(t).split('\n').forEach(function (ln) { var ind = (ln.match(/^[\u3000 ]*/) || [''])[0], cur = '', w = 0;
    if (!ln) { out.push(''); return; }
    for (var i = 0; i < ln.length; i++) { var c = ln.charAt(i), cw = c.charCodeAt(0) < 128 ? 0.55 : 1; if (w + cw > SHA_PDF_W && cur.trim()) { out.push(cur); cur = ind; w = ind.length; } cur += c; w += cw; }
    out.push(cur); }); return out; }
function shaEsc_(s) { return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;'); }

/* 在編輯器執行 shaVerify('SLV-1218-7K3F')：列出那份文件的紀錄（驗證時用） */

/* ---------- gas-1.007 合約版號（全員鎖定）、律師審核、正式版檔案、確認碼邀請 ----------
   vs（工作表）：n＝最後一次全員鎖定的版號、st＝draft／locked／review／returned／official、base＝第 n 版的內容快照（比對變更用）、lk＝誰鎖定了、rv＝律師審核、off＝正式版。
   files（工作表）：檔案編號、給誰、第幾版（不含密碼）。密碼只存在指令碼屬性 SHA_FP（不備份到 D1；檔案在 Cloudflare，兩邊分開）。
   檔案上傳、下載：網頁向這裡拿一次性的通行碼，再到新主機（Cloudflare）存取；新主機會回頭用 shaTk 問這裡通行碼對不對。 */
var SHA_LIFF = '2011703958-Q8mb4HF5', SHA_CODE_MS = 600000;
function shaLiff_(q) { return 'https://liff.line.me/' + (prop_('CF_LIFF') || SHA_LIFF) + '?view=sha' + (q || ''); }
function shaVs_(A) { var v = shaGet_(A, 'vs', {}); v.n = v.n || 0; v.st = v.st || 'draft'; v.lk = v.lk || {}; v.off = v.off || []; return v; }
function shaShs_(A, PP) { var RL = shaGet_(A, 'role', {}), o = {}; for (var k in PP) if (/^SHA_PII_/.test(k)) o[k.slice(8)] = 1; for (var u in RL) if (RL[u].sh === 1) o[u] = 1; return Object.keys(o); }   // 股東：有填簽約個資，或選了「是股東」
function shaSnap_(A) { var f = {}, me = {}; for (var k in A) { var v = A[k].v; if (!v) continue; if (k.indexOf('f:') === 0) f[k.slice(2)] = v.v || ''; else if (k.indexOf('me:') === 0) me[k.slice(3)] = v.f || {}; } return { f: f, me: me }; }
function shaJ_(s, d) { if (!s) return d; try { var v = JSON.parse(s); return v == null ? d : v; } catch (e) { return d; } }   // 讀 JSON：沒有或壞掉就用預設值
function shaFP_() { return shaJ_(PropertiesService.getScriptProperties().getProperty('SHA_FP'), {}); }
function shaFPput_(o) { PropertiesService.getScriptProperties().setProperty('SHA_FP', JSON.stringify(o)); }

function shaDrop_(fs, pick) { var FP = shaFP_(), gone = []; for (var id in fs) if (pick(fs[id])) { gone.push(id); delete fs[id]; delete FP[id]; } shaFPput_(FP); shaGone_(gone); return gone.length; }   // 作廢檔案：密碼刪掉、檔案交給新主機刪
function shaPw_() { var A = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789', s = ''; for (var i = 0; i < 12; i++) s += A.charAt(Math.floor(Math.random() * A.length)); return s.slice(0, 4) + '-' + s.slice(4, 8) + '-' + s.slice(8); }
function shaTkNew_(fid, m) { var t = Utilities.getUuid().replace(/-/g, '') + Utilities.getUuid().replace(/-/g, '').slice(0, 8); CacheService.getScriptCache().put('shatk_' + t, JSON.stringify({ fid: fid, m: m }), 600); return t; }
// 新主機問：這個通行碼可以存取哪個檔案（不鎖定、不寫工作表）。上傳的通行碼用一次就作廢

// 通知：有綁 Telegram 發 Telegram，沒有就用 LINE（官方帳號）
function shaTell_(u, title, body, btnText, url) { try { var tid = tgMap_()[u]; if (tid && tgSend_(tid, title + '\n' + body, '股東協議', '', { text: btnText || '打開', url: url || shaLiff_() })) return 'tg';
  var r = linePush_(u, title + '｜' + body, '股東協議', '', { type: 'flex', altText: title, contents: { type: 'bubble', size: 'kilo', body: { type: 'box', layout: 'vertical', spacing: 'sm', contents: [{ type: 'text', text: title, weight: 'bold', size: 'md', wrap: true }, { type: 'text', text: body, size: 'sm', color: '#666666', wrap: true }] },
    footer: { type: 'box', layout: 'vertical', contents: [{ type: 'button', style: 'primary', color: '#6f7d62', height: 'sm', action: { type: 'uri', label: btnText || '打開', uri: url || shaLiff_() } }] } } });
  return r.sent ? 'line' : r.why || ''; } catch (e) { return ''; } }
function shaTellAdm_(title, body) { try { bcastTo_('manager').concat(Object.keys(members_()).filter(function (u) { return adminOf_(members_()[u]) === 'owner'; })).filter(function (u, i, a) { return a.indexOf(u) === i; }).forEach(function (u) { if (tgMap_()[u]) shaTell_(u, title, body); }); } catch (e) { } }
function shaLabel_(vs) { return vs.st === 'draft' || vs.st === 'returned' ? (vs.n ? '第 ' + vs.n + ' 版修訂中（草稿）' : '初版（草稿）') : '合約第 ' + vs.n + ' 版'; }
// 內容有改：律師審核中不能改；自己鎖定中要先解鎖；有人改了，所有人的鎖定一起解除
function shaEdit_(sh, A, me, vs) { if (vs.st === 'review') throw new Error('律師審核中，不能修改'); if (vs.lk[me.uid]) throw new Error('你已鎖定，要修改請先按「解除鎖定」');
  if (Object.keys(vs.lk).length || vs.st === 'locked' || vs.st === 'official') { vs.lk = {}; if (vs.st !== 'returned') vs.st = 'draft'; shaPut_(sh, A, 'vs', vs); } }
// 律師審核結果：ok＝成為正式版；不 ok＝退回、全員解鎖
function shaRvDone_(sh, A, vs, ok, by, now, shs) { vs.rv.res = ok ? 'ok' : 'fix'; vs.rv.done = now; vs.rv.dby = by; vs.lk = {};
  if (ok) { vs.st = 'official'; vs.off.push({ no: vs.off.length + 1, n: vs.n, at: now, by: by }); } else vs.st = 'returned';
  shaPut_(sh, A, 'vs', vs); shaLog_(sh, A, ok ? 'official' : 'returned', by, now, ok ? '正式 ' + vs.off.length + ' 版（第 ' + vs.n + ' 版）' : '第 ' + vs.n + ' 版');
  var t = ok ? '股東協議書：正式 ' + vs.off.length + ' 版成立' : '股東協議書：律師退回第 ' + vs.n + ' 版', b = ok ? '第 ' + vs.n + ' 版已完成律師審核。正式版檔案發行後，會另外傳開啟密碼給你。' : '共 ' + Object.keys(vs.rv.flags || {}).length + ' 處待修正' + (vs.rv.text ? '（另附律師意見）' : '') + '，請到股東協議頁查看並修改，所有人的鎖定已解除。';
  shs.forEach(function (u) { shaTell_(u, t, b, '打開股東協議頁'); }); shaTellAdm_(t, b);
  if (ok) Object.keys(members_()).forEach(function (u) { if (adminOf_(members_()[u]) === 'owner') shaTell_(u, '請發行正式 ' + vs.off.length + ' 版檔案', '請用電腦打開股東協議頁，輸入你的身分證字號，產生每位股東各自密碼的 PDF。', '打開股東協議頁'); }); }
// 律師看到的內容：只有共同約定、每位股東的資料（代號），沒有修改紀錄、意見、名字
function shaLawOut_(A, me, vs, extra) { var o = shaOut_(A, me, false, '律師', Date.now()), F = {};
  for (var k in o.F) F[k] = { v: o.F[k].v };
  var fs = shaGet_(A, 'files', {}), lf = null; for (var id in fs) if (fs[id].k === 'law') lf = { fid: id, id: fs[id].id, n: fs[id].n };
  var out = { law: true, me: { name: (shaGet_(A, 'acl', {})[me.uid] || {}).name || '律師', adm: false }, F: F, M: o.M.map(function (x) { return { lab: x.lab, f: x.f }; }), vs: { n: vs.n, st: vs.st, label: shaLabel_(vs), rv: vs.rv || null }, lf: lf, ok: true };
  if (extra) for (var e in extra) out[e] = extra[e]; return out; }
function shaLog_(sh, A, k, by, now, x, u, xu) { var L = shaGet_(A, 'log', { L: [] }); L.L = (L.L || []).concat([{ k: k, by: by, at: now, x: x || '', u: u || '', xu: xu || '' }]).slice(-300); shaPut_(sh, A, 'log', L); }   // gas-1.004 紀錄：進入、匯出、確定版、審核…
var SHA_ME_K = ['sh_way', 'sh_amt', 'sh_pct', 'sh_due', 'sh_role', 'sh_time', 'sh_pay', 'sh_job'];
function sha_(req, me) {
  var op = String(req.op || 'get'), sh = shaSheet_(), A = shaAll_(sh), now = Date.now(), m = members_()[me.uid] || null;
  var adm = !!(m && ADMIN_ROLES[adminOf_(m)] && !m.kiosk && !isKiosk_(me.uid)), acl = shaGet_(A, 'acl', {}), rq = shaGet_(A, 'req', {}), inv = shaGet_(A, 'inv', {});
  var ok = adm || !!acl[me.uid];
  var nameOf = function () { if (adm) { var t = ''; try { t = tcAt_(m, Utilities.formatDate(new Date(), TZ, 'yyyy-MM-dd')); } catch (e) { } return (t || m.name || ADMIN_ROLES[adminOf_(m)]) + ''; } return (acl[me.uid] && acl[me.uid].name) || '股東'; };
  var tok = shaStr_(req.inv, 40), invOk = !!(tok && inv[tok] && inv[tok].exp > now);
  if (!ok) {   // gas-1.007 受邀的人：看完隱私告知 → 系統發 4 位數確認碼給邀請人 → 邀請人告訴他 → 輸入正確就進來
    var r0 = rq[me.uid], ivx = invOk ? inv[tok] : r0 && inv[r0.inv];
    if (op === 'code') {
      if (!invOk && !(r0 && ivx)) throw new Error('這個邀請已經過期，請重新跟邀請你的人要一次連結');
      if (r0 && r0.sent && now - r0.sent < 60000) throw new Error('剛剛才傳過，請 1 分鐘後再試');
      var cd = String(1000 + Math.floor(Math.random() * 9000)), ivr = ivx || inv[tok];
      rq[me.uid] = { name: shaStr_(me.name, 40), line: shaStr_(me.name, 40), at: now, inv: tok || (r0 && r0.inv), code: cd, exp: now + SHA_CODE_MS, tries: 0, sent: now, kind: ivr.kind || 'sh', iu: ivr.u || '', iln: ivr.ln || '' }; shaPut_(sh, A, 'req', rq);
      var via = ivr.u ? shaTell_(ivr.u, '股東協議資料：確認碼', (me.name || '有人') + '（LINE 名稱）正在使用你的' + (ivr.kind === 'law' ? '律師' : '') + '邀請連結。\n確認碼：' + cd + '\n10 分鐘內有效。不認識這個人請不要告訴他。', '打開股東協議頁') : '';
      if (!ivr.u) try { mgrTg_('股東協議資料：確認碼', (me.name || '有人') + ' 的確認碼：' + cd, '股東協議'); } catch (e) { }
      return { need: 'code', inviter: ivr.ln || '邀請你的人', kind: ivr.kind || 'sh', via: via, exp: now + SHA_CODE_MS };
    }
    if (op === 'verify') {
      if (!r0 || !r0.code) throw new Error('請先按「確定」取得確認碼');
      if (r0.exp < now) throw new Error('確認碼已經過期，請按「重新傳送」');
      if (String(req.code || '') !== r0.code) { r0.tries = (r0.tries || 0) + 1; if (r0.tries >= 5) { delete rq[me.uid]; shaPut_(sh, A, 'req', rq); throw new Error('錯太多次，請重新跟邀請你的人要一次連結'); }
        shaPut_(sh, A, 'req', rq); throw new Error('確認碼不對，還可以再試 ' + (5 - r0.tries) + ' 次'); }
      acl[me.uid] = { name: r0.name, line: r0.line, at: now, by: r0.iln || '', kind: r0.kind || 'sh', iu: r0.iu || '' }; delete rq[me.uid]; shaPut_(sh, A, 'acl', acl); shaPut_(sh, A, 'req', rq);
      shaLog_(sh, A, r0.kind === 'law' ? 'joinlaw' : 'join', r0.iln || '', now, r0.name, r0.iu || '', me.uid);
      A = shaAll_(sh); return r0.kind === 'law' ? shaLawOut_(A, me, shaVs_(A)) : shaOut_(A, me, false, r0.name || '股東', now);
    }
    if (r0 && r0.code && r0.exp > now && inv[r0.inv]) return { need: 'code', inviter: r0.iln || '邀請你的人', kind: r0.kind || 'sh', exp: r0.exp };
    if (tok) return { need: invOk ? 'notice' : 'expired', inviter: invOk ? inv[tok].ln || '邀請你的人' : '', kind: invOk ? inv[tok].kind || 'sh' : 'sh' };
    throw new Error('這一頁只有受邀的人可以查看');
  }
  var by = nameOf(), tgt = req.uid ? ((acl[req.uid] || rq[req.uid] || {}).name || '') : '', vs = shaVs_(A), PPa = PropertiesService.getScriptProperties().getProperties(), shs = shaShs_(A, PPa), own1 = !!(m && adminOf_(m) === 'owner');
  if (!adm && acl[me.uid] && acl[me.uid].kind === 'law') {   // gas-1.007 律師：只能看內容、下載審閱檔、選審核方式、線上審核
    by = '律師';
    if (op === 'get' && req.enter) shaLog_(sh, A, 'enter', by, now, '', me.uid);
    if (op === 'lmode') { if (vs.st !== 'review') throw new Error('目前沒有待審核的版本'); var md = req.mode === 'paper' ? 'paper' : 'online'; vs.rv.mode = md; vs.rv.lat = now; shaPut_(sh, A, 'vs', vs); shaLog_(sh, A, 'lmode', by, now, md === 'paper' ? '書面審核' : '線上審核', me.uid);
      shaTellAdm_('股東協議書：律師選擇' + (md === 'paper' ? '書面審核' : '線上審核'), '第 ' + vs.n + ' 版。' + (md === 'paper' ? '律師會另行通知結果，收到後請到股東協議頁貼上意見並按「需修正」或「無意見」。' : '律師會直接在網頁上審核。')); }
    else if (op === 'lrev') { if (vs.st !== 'review') throw new Error('目前沒有待審核的版本'); var FL = {}, rf = req.flags || {}; Object.keys(rf).slice(0, 200).forEach(function (k) { if (/^[a-z0-9_]+$/.test(k)) FL[k] = shaStr_(rf[k], 500); });
      vs.rv.mode = 'online'; vs.rv.flags = FL; vs.rv.note = shaStr_(req.note, 3000); shaRvDone_(sh, A, vs, !Object.keys(FL).length, by, now, shs); }
    else if (op === 'tk') { var fsL = shaGet_(A, 'files', {}), fL = fsL[shaStr_(req.fid, 40)]; if (!fL || fL.k !== 'law') throw new Error('檔案已經更新，請重新整理'); shaLog_(sh, A, 'dl', by, now, fL.id, me.uid);
      return shaLawOut_(shaAll_(sh), me, vs, { tk: shaTkNew_(req.fid, 'get'), p: (shaFP_()[req.fid] || {}).p || '' }); }
    else if (op !== 'get') throw new Error('律師只能審核，不能修改');
    return shaLawOut_(shaAll_(sh), me, shaVs_(shaAll_(sh)));
  }
  if (op === 'get' && req.enter) shaLog_(sh, A, 'enter', by, now, '', me.uid);
  if (op === 'log') { var lk = String(req.k || ''); if (['json'].indexOf(lk) < 0) throw new Error('紀錄類型不正確'); shaLog_(sh, A, lk, by, now, '', me.uid); }
  else if (op === 'set') {
    var f = shaStr_(req.f, 30); if (!/^[a-z0-9_]+$/.test(f)) throw new Error('欄位不正確');
    var x = shaGet_(A, 'f:' + f, { v: '', hist: [] }), v = shaStr_(req.v);
    if (x.v !== v) { shaEdit_(sh, A, me, vs); x.hist = (x.hist || []).concat(x.at ? [{ v: x.v, by: x.by, at: x.at }] : []).slice(-15); x.v = v; x.by = by; x.uid = me.uid; x.at = now; shaPut_(sh, A, 'f:' + f, x); }
  } else if (op === 'me') {
    if ((shaGet_(A, 'role', {})[me.uid] || {}).sh === 0) throw new Error('你選了「不是股東」，不用填我的資料');
    shaEdit_(sh, A, me, vs); var mine = shaGet_(A, 'me:' + me.uid, { f: {} }), F = req.fields || {};
    Object.keys(F).slice(0, 30).forEach(function (k) { if (/^sh_[a-z0-9_]+$/.test(k)) mine.f[k] = shaStr_(F[k], 500); });
    mine.name = by; mine.adm = adm; mine.at = now; if (!mine.at0) mine.at0 = now; shaPut_(sh, A, 'me:' + me.uid, mine);
  } else if (op === 'dsig' || op === 'pdf') {   // gas-1.008 匯出合約書（部份遮擋版本）：PDF 改在手機上產生，這裡只發文件編號、驗證碼
    var dh = String(req.h || ''); if (!/^[0-9a-f]{64}$/.test(dh)) throw new Error('請重新整理頁面再匯出');
    var PDd = shaGet_(A, 'pdfs', {}), dd = shaNewId_(PDd), dl = shaLabel_(vs), dcd = shaCode_(dd, 'pdf', dh), o0 = shaOut_(A, me, adm, by, now), myL = ((o0.P || []).filter(function (x) { return x.mine; })[0] || {}).lab, dby = adm ? by : myL || '股東';
    PDd[dd] = { k: 'pdf', ver: dl, by: dby, u: me.uid, at: now, h: dh, ph: (req.ph || []).slice(0, 200).map(function (x) { return String(x).slice(0, 64); }), code: dcd }; shaPut_(sh, A, 'pdfs', PDd); shaLog_(sh, A, 'draft', dby, now, dd, me.uid);
    return shaOut_(A, me, adm, by, now, { dsig: { id: dd, code: dcd, label: dl, by: dby } });
  } else if (op === 'fsig') {   // gas-1.006 確定版檔案：只收手機算好的內容指紋（完整個資不會送到主機），發文件編號和驗證碼
    if (!(m && adminOf_(m) === 'owner')) throw new Error('只有老闆可以匯出確定版');
    var fh = String(req.h || ''); if (!/^[0-9a-f]{64}$/.test(fh)) throw new Error('指紋格式不正確');
    var FP = shaGet_(A, 'pdfs', {}), fid = shaNewId_(FP).replace('SLV-', 'SLV-F'), fc = shaCode_(fid, 'final', fh);
    FP[fid] = { k: 'final', by: by, u: me.uid, at: now, h: fh, code: fc }; shaPut_(sh, A, 'pdfs', FP); shaLog_(sh, A, 'final', by, now, fid, me.uid);
    return shaOut_(shaAll_(sh), me, adm, by, now, { fsig: { id: fid, code: fc } });
  } else if (op === 'lock') {   // gas-1.007 我的資料無誤，鎖定；全部股東都鎖定 → 合約第 n 版
    if (vs.st === 'review') throw new Error('律師審核中'); if (shs.indexOf(me.uid) < 0) throw new Error('只有股東可以鎖定');
    vs.lk[me.uid] = now; shaLog_(sh, A, 'lock', by, now, '', me.uid);
    if (shs.every(function (u) { return vs.lk[u]; })) { vs.n++; vs.st = 'locked'; var sn = shaSnap_(A); vs.base = { at: now, f: sn.f, me: sn.me }; vs.rv = null;
      shaLog_(sh, A, 'ver', by, now, '合約第 ' + vs.n + ' 版'); shaTellAdm_('股東協議書：全員鎖定', '合約第 ' + vs.n + ' 版成立，老闆可以送律師審核。'); }
    shaPut_(sh, A, 'vs', vs);
  } else if (op === 'unlock') {
    if (vs.st === 'review') throw new Error('律師審核中，審核完才能解除鎖定'); if (shs.indexOf(me.uid) < 0 && !adm) throw new Error('只有股東可以解除鎖定');
    vs.lk = {}; if (vs.st === 'locked' || vs.st === 'official') vs.st = 'draft'; shaPut_(sh, A, 'vs', vs); shaLog_(sh, A, 'unlock', by, now, '', me.uid);
  } else if (op === 'prep') {   // 老闆產生檔案前：拿文件編號、驗證碼、上傳通行碼（內容指紋由手機算，完整個資不送來）
    if (!own1) throw new Error('只有老闆可以產生檔案'); var kk = req.k === 'off' ? 'off' : 'law', ph0 = String(req.h || '');
    if (kk === 'law' && vs.st !== 'locked') throw new Error('要全員鎖定後才能送律師'); if (kk === 'off' && vs.st !== 'official') throw new Error('還沒有正式版');
    if (!/^[0-9a-f]{64}$/.test(ph0)) throw new Error('指紋格式不正確');
    var PDx = shaGet_(A, 'pdfs', {}), did = shaNewId_(PDx).replace('SLV-', kk === 'law' ? 'SLV-L' : 'SLV-O'), dcode = shaCode_(did, kk, ph0), up = [];
    PDx[did] = { k: kk, n: vs.n, by: by, u: me.uid, at: now, h: ph0, ph: (req.ph || []).slice(0, 200).map(function (x) { return String(x).slice(0, 64); }), code: dcode }; shaPut_(sh, A, 'pdfs', PDx);
    for (var q = 0; q < Math.min(30, Math.max(1, Number(req.cnt) || 1)); q++) { var fid0 = Utilities.getUuid().replace(/-/g, ''); up.push({ fid: fid0, t: shaTkNew_(fid0, 'put') }); }
    CacheService.getScriptCache().put('shaprep_' + did, JSON.stringify(up.map(function (x) { return x.fid; })), 3600);
    return shaOut_(A, me, adm, by, now, { prep: { id: did, code: dcode, up: up, labs: shaOut_(A, me, adm, by, now).P.map(function (x) { return x.lab; }) } });
  } else if (op === 'send' || op === 'issue') {
    if (!own1) throw new Error('只有老闆可以操作'); var pf = shaJ_(CacheService.getScriptCache().get('shaprep_' + shaStr_(req.id, 30)), []), fs = shaGet_(A, 'files', {}), FPx = shaFP_();
    if (op === 'send') { if (vs.st !== 'locked') throw new Error('要全員鎖定後才能送律師'); if (pf.indexOf(req.fid) < 0) throw new Error('檔案已過期，請重新產生');
      shaDrop_(fs, function (x) { return x.k === 'law'; }); FPx = shaFP_(); fs[req.fid] = { k: 'law', n: vs.n, id: req.id, at: now }; FPx[req.fid] = { p: shaStr_(req.p, 40) }; shaFPput_(FPx); shaPut_(sh, A, 'files', fs);
      vs.st = 'review'; vs.rv = { n: vs.n, at: now, by: by, mode: '', id: req.id, flags: {} }; shaPut_(sh, A, 'vs', vs); shaLog_(sh, A, 'send', by, now, '第 ' + vs.n + ' 版・' + req.id, me.uid);
      Object.keys(acl).forEach(function (u) { if (acl[u].kind === 'law') shaTell_(u, '股東協議書：第 ' + vs.n + ' 版待審核', '請打開頁面下載審閱用 PDF（開啟密碼由你自己設定），並選擇線上審核或書面審核。', '打開審核頁'); });
      shaTellAdm_('股東協議書：已送律師審核', '第 ' + vs.n + ' 版。審核完成前股東不能解除鎖定。'); }
    else { if (vs.st !== 'official') throw new Error('還沒有正式版'); var L0 = req.list || [], offc = vs.off[vs.off.length - 1];
      if (!L0.length || L0.some(function (x) { return pf.indexOf(x.fid) < 0; })) throw new Error('檔案已過期，請重新產生');
      shaDrop_(fs, function (x) { return x.k === 'off'; }); FPx = shaFP_(); var sent = {};
      L0.slice(0, 30).forEach(function (x) { var uu = shaStr_(x.u, 40); if (shs.indexOf(uu) < 0) return; fs[x.fid] = { k: 'off', u: uu, n: vs.n, no: offc.no, id: req.id, lab: shaStr_(x.lab, 10), at: now }; FPx[x.fid] = { p: shaStr_(x.p, 40) };
        sent[x.lab] = shaTell_(uu, '股東協議書 正式 ' + offc.no + ' 版', '文件編號 ' + req.id + '（' + x.lab + ' 專用）\n開啟密碼請按下方按鈕查看，不會出現在對話裡。', '查看密碼', shaLiff_('&pw=' + x.fid)); });
      shaFPput_(FPx); shaPut_(sh, A, 'files', fs); offc.iss = now; offc.id = req.id; shaPut_(sh, A, 'vs', vs); shaLog_(sh, A, 'issue', by, now, '正式 ' + offc.no + ' 版・' + req.id, me.uid);
      return shaOut_(shaAll_(sh), me, adm, by, now, { sent: sent }); }
  } else if (op === 'tk' || op === 'pw' || op === 'resend') {   // 下載自己的正式版、查看密碼、重新傳送密碼
    var fs2 = shaGet_(A, 'files', {}), fid2 = shaStr_(req.fid, 40), f2 = fs2[fid2];
    if (!f2) throw new Error('這份檔案已經作廢（已發行新版或已清除），請到股東協議頁看最新的');
    var mineF = f2.k === 'off' && f2.u === me.uid, lawF = f2.k === 'law' && own1; if (!mineF && !lawF) throw new Error('這份檔案不是給你的');
    if (op === 'tk') { shaLog_(sh, A, 'dl', by, now, f2.id + (f2.lab ? '（' + f2.lab + '）' : ''), me.uid); return shaOut_(shaAll_(sh), me, adm, by, now, { tk: shaTkNew_(fid2, 'get'), p: lawF ? (shaFP_()[fid2] || {}).p || '' : undefined }); }
    if (op === 'pw') { if (!mineF) throw new Error('這份檔案不是給你的'); shaLog_(sh, A, 'pwview', by, now, f2.id, me.uid); return shaOut_(shaAll_(sh), me, adm, by, now, { pw: { p: (shaFP_()[fid2] || {}).p || '', id: f2.id, no: f2.no, lab: f2.lab } }); }
    var via2 = shaTell_(me.uid, '股東協議書 正式 ' + f2.no + ' 版', '文件編號 ' + f2.id + '（' + f2.lab + ' 專用）\n開啟密碼請按下方按鈕查看，不會出現在對話裡。', '查看密碼', shaLiff_('&pw=' + fid2));
    return shaOut_(A, me, adm, by, now, { resent: via2 });
  } else if (op === 'paper') {   // 律師書面審核（或律師沒有上系統）：老闆、主管貼上律師意見，按需修正／無意見
    if (!adm) throw new Error('只有老闆、主管可以操作'); if (vs.st !== 'review') throw new Error('目前沒有待審核的版本'); if (vs.rv.mode === 'online') throw new Error('律師選了線上審核，請等律師在網頁上完成');
    vs.rv.mode = 'paper'; vs.rv.text = shaStr_(req.text, 5000); vs.rv.flags = {}; shaRvDone_(sh, A, vs, req.res === 'ok', by, now, shs);
  } else if (op === 'role') {   // gas-1.005 第一次進來回答「是不是股東」；不是股東：個資、我的資料都不顯示，匯出一律代號
    var RL = shaGet_(A, 'role', {}), isS = !!req.sh;
    if (!isS && PropertiesService.getScriptProperties().getProperty('SHA_PII_' + me.uid)) throw new Error('你已經填了股東個資，要改成「不是股東」請老闆協助');
    RL[me.uid] = { sh: isS ? 1 : 0, name: by, at: now }; shaPut_(sh, A, 'role', RL); shaLog_(sh, A, isS ? 'role1' : 'role0', by, now, '', me.uid);
  } else if (op === 'nk') {   // gas-1.005 老闆不是股東：只用身分證字號建立解密金鑰（不存成股東個資）
    var PN = PropertiesService.getScriptProperties(), KN = safeParse_(PN.getProperty('SHA_KEY') || '');
    if (!(m && adminOf_(m) === 'owner')) throw new Error('只有老闆可以建立解密金鑰');
    if (KN && KN.pub) throw new Error('金鑰已經建立，請重新整理');
    if (!(req.nk && req.nk.pub && req.nk.wrap)) throw new Error('金鑰資料不完整');
    KN = { pub: shaStr_(req.nk.pub, 1000), wraps: {}, by: by, at: now }; KN.wraps[me.uid] = shaStr_(req.nk.wrap, 4000); PN.setProperty('SHA_KEY', JSON.stringify(KN));
  } else if (op === 'cm') {
    var s = shaStr_(req.s, 20), t = shaStr_(req.t, 500).trim(); if (!/^[a-z0-9]+$/.test(s) || !t) throw new Error('意見不能空白');
    var L = shaGet_(A, 'cm:' + s, { L: [] }); L.L = (L.L || []).concat([{ by: by, uid: me.uid, t: t, at: now }]).slice(-200); shaPut_(sh, A, 'cm:' + s, L);
  } else if (op === 'pii') {   // gas-1.004 簽約用個資：手機上用公鑰加密後才送來，這裡只存亂碼＋遮蔽後的文字（存在指令碼屬性：沒有版本紀錄、不備份到 D1）
    var mk = req.mask || {}, enc = shaStr_(req.enc, 8000), PP = PropertiesService.getScriptProperties(), K0 = safeParse_(PP.getProperty('SHA_KEY') || '');
    if (!String(mk.name || '').trim()) throw new Error('至少要填姓和稱謂（先生／小姐）'); shaEdit_(sh, A, me, vs);
    if (req.nk && req.nk.pub && req.nk.wrap) { if (!(m && adminOf_(m) === 'owner')) throw new Error('只有老闆可以建立解密金鑰');   // 老闆填身分證字號時建立金鑰，解密密碼＝老闆的身分證字號
      if (K0 && K0.pub) throw new Error('金鑰已經建立，請重新整理後再存一次'); K0 = { pub: shaStr_(req.nk.pub, 1000), wraps: {}, by: by, at: now }; K0.wraps[me.uid] = shaStr_(req.nk.wrap, 4000); PP.setProperty('SHA_KEY', JSON.stringify(K0)); }
    if (enc && !(K0 && K0.pub)) throw new Error('還沒有解密金鑰，請重新整理後再試');
    var mo = {}; ['name', 'fn', 'id', 'bd', 'addr', 'tel'].forEach(function (k) { mo[k] = shaStr_(mk[k], 40); });
    var old0 = safeParse_(PP.getProperty('SHA_PII_' + me.uid) || '') || {};
    PP.setProperty('SHA_PII_' + me.uid, JSON.stringify({ mask: mo, enc: enc, by: by, at: now, at0: old0.at0 || old0.at || now, adm: adm }));   // at0：第一次填的時間（股東A、B 的順序不會變）
  } else if (op === 'finstart' || op === 'agree') {   // gas-1.004 確定版：送出後所有股東（有填簽約個資的人）都按同意才成立；內容再改就要重送
    var fin = shaGet_(A, 'fin', {}), hh = shaHash_(A);
    if (op === 'finstart') { if (!adm) throw new Error('只有老闆、主管可以送出確定版'); fin = { ver: now, at: now, by: by, hash: hh, ok: {} }; shaPut_(sh, A, 'fin', fin); }
    else { if (!PropertiesService.getScriptProperties().getProperty('SHA_PII_' + me.uid)) throw new Error('只有股東（有填簽約用個人資料的人）可以按同意');
      if (!fin.ver || Number(req.ver) !== fin.ver) throw new Error('確定版已經更新，請重新整理');
      if (fin.hash !== hh) throw new Error('送出確定版之後內容有改過，要重新送出確定版');
      fin.ok = fin.ok || {}; fin.ok[me.uid] = now; shaPut_(sh, A, 'fin', fin); }
  } else if (op === 'wrap' || op === 'piiclear') {
    if (!adm) throw new Error('只有老闆、主管可以操作');
    var PK = PropertiesService.getScriptProperties();
    if (op === 'wrap') { throw new Error('正式版只有老闆可以解開');
      var W = req.wraps || {}; Object.keys(W).slice(0, 20).forEach(function (u) { var mm = members_()[u]; if (mm && ADMIN_ROLES[adminOf_(mm)] && PK.getProperty('SHA_PII_' + u)) K1.wraps[u] = shaStr_(W[u], 4000); });
      PK.setProperty('SHA_KEY', JSON.stringify(K1)); }
    else { var fs3 = shaGet_(A, 'files', {}); shaDrop_(fs3, function () { return true; }); shaPut_(sh, A, 'files', fs3); PK.deleteProperty('SHA_FP');   // gas-1.007 檔案、密碼一起刪
      Object.keys(PK.getProperties()).forEach(function (k) { if (/^SHA_PII_/.test(k) || k === 'SHA_KEY') PK.deleteProperty(k); });
      var cl = shaGet_(A, 'log', { L: [] }); cl.L = (cl.L || []).concat([{ k: 'piiclear', by: by, at: now }]).slice(-50); shaPut_(sh, A, 'log', cl); }
  } else if (op === 'inv' || op === 'allow' || op === 'deny' || op === 'rm') {
    if (!adm) throw new Error('只有老闆、主管可以邀請或審核');
    if (op === 'inv') { for (var k in inv) if (!(inv[k].exp > now - 864e5)) delete inv[k];
      if (req.kind === 'law' && !own1) throw new Error('只有老闆可以邀請律師');
      var nt = Utilities.getUuid().replace(/-/g, '').slice(0, 24); inv[nt] = { exp: now + SHA_INV_MS, by: by, at: now, u: me.uid, ln: shaStr_(me.name, 40), kind: req.kind === 'law' ? 'law' : 'sh' }; shaPut_(sh, A, 'inv', inv); shaLog_(sh, A, req.kind === 'law' ? 'invlaw' : 'inv', by, now, '', me.uid); return shaOut_(A, me, adm, by, now, { tok: nt, exp: now + SHA_INV_MS, ln: me.name || '' }); }
    var u = shaStr_(req.uid, 40);
    if (op === 'allow') { if (!rq[u]) throw new Error('找不到這筆申請'); acl[u] = { name: rq[u].name, line: rq[u].line, at: now, by: by }; delete rq[u]; shaPut_(sh, A, 'acl', acl); shaPut_(sh, A, 'req', rq); }
    if (op === 'deny') { delete rq[u]; shaPut_(sh, A, 'req', rq); }
    if (op === 'rm') { delete acl[u]; shaPut_(sh, A, 'acl', acl); }
  } else if (op !== 'get') throw new Error('不支援的操作');
  if (['finstart', 'agree', 'allow', 'deny', 'rm', 'inv'].indexOf(op) >= 0) shaLog_(sh, A, op, by, now, tgt, me.uid, req.uid || '');
  return shaOut_(A, me, adm, by, now);
}
// gas-1.004 內容指紋：共同填寫、每人的資料、簽約個資（有沒有改過）；確定版送出後內容有改，指紋就不同
function shaHash_(A) {
  var o = [], PP = PropertiesService.getScriptProperties().getProperties();
  Object.keys(A).sort().forEach(function (k) { var v = A[k].v; if (!v) return; if (k.indexOf('f:') === 0) o.push(k + '=' + (v.v || '')); else if (k.indexOf('me:') === 0) o.push(k + '=' + JSON.stringify(v.f || {})); });
  Object.keys(PP).sort().forEach(function (k) { if (/^SHA_PII_/.test(k)) { var x = safeParse_(PP[k]) || {}; o.push(k + '=' + JSON.stringify(x.mask || {}) + (x.enc || '').length + String(x.enc || '').slice(-24)); } });
  var s = o.join('\n'), h1 = 2166136261, h2 = 5381; for (var i = 0; i < s.length; i++) { var c = s.charCodeAt(i); h1 = Math.imul(h1 ^ c, 16777619) >>> 0; h2 = (Math.imul(h2, 33) + c) >>> 0; }
  return h1.toString(16) + h2.toString(16) + s.length;
}
function shaMaskN_(s) { s = String(s || ''); return s ? s.charAt(0) + '○○' : ''; }
function shaOut_(A, me, adm, by, now, extra) {
  var F = {}, M = [], C = {};
  for (var k in A) { var v = A[k].v; if (!v || typeof v !== 'object') continue;
    if (k.indexOf('f:') === 0) F[k.slice(2)] = { v: v.v || '', by: v.by || '', at: v.at || 0, hist: v.hist || [] };
    else if (k.indexOf('me:') === 0) M.push({ uid: k.slice(3), name: v.name || '', f: v.f || {}, at: v.at || 0, mine: k.slice(3) === me.uid });
    else if (k.indexOf('cm:') === 0) C[k.slice(3)] = (v.L || []).map(function (x) { return { by: x.by, t: x.t, at: x.at }; }); }
  // gas-1.004 個資：每個人只看得到自己的（遮蔽版）；別人一律以「股東A、B…」表示、全部不揭露。只有老闆拿得到加密資料，能用自己的身分證字號解開
  var PP = PropertiesService.getScriptProperties().getProperties(), key = safeParse_(PP.SHA_KEY || ''), P = [], nm = {}, first = {}, mm0 = members_()[me.uid], own = !!(mm0 && adminOf_(mm0) === 'owner');
  var acl0 = shaGet_(A, 'acl', {}), RL0 = shaGet_(A, 'role', {}), ns = function (u) { return (RL0[u] || {}).sh === 0 && !PP['SHA_PII_' + u]; };
  M = M.filter(function (x) { return !ns(x.uid); });
  for (var k2 in A) if (k2.indexOf('me:') === 0 && A[k2].v && !ns(k2.slice(3))) { var u2 = k2.slice(3); nm[u2] = A[k2].v.name || ''; first[u2] = Math.min(first[u2] || 9e15, Number(A[k2].v.at0 || A[k2].v.at) || 9e15); }
  var PX = {}; for (var pk in PP) if (/^SHA_PII_/.test(pk)) { var u3 = pk.slice(8); PX[u3] = safeParse_(PP[pk]) || {}; first[u3] = Math.min(first[u3] || 9e15, Number(PX[u3].at0 || PX[u3].at) || 9e15); }
  var ord = Object.keys(first).sort(function (a, b) { return first[a] - first[b]; }), lab = {}; ord.forEach(function (u, i) { lab[u] = '股東' + (i < 26 ? String.fromCharCode(65 + i) : i + 1); });
  // gas-1.005 股東之間只公開姓名（填的稱呼，例：李先生）：有填身分證字號的股東、老闆才看得到；不是股東、沒填身分證字號的只看到代號。LINE 名稱一律不顯示
  var idOk = function (u) { var q = PX[u] && PX[u].mask; return !!(q && q.id && q.id !== '（不揭露）'); }, canN = own || idOk(me.uid);
  var pubN = function (u) { return (PX[u] && PX[u].mask && PX[u].mask.name) || ''; }, dn = function (u) { return lab[u] ? (canN && pubN(u) ? pubN(u) + '（' + lab[u] + '）' : lab[u]) : ''; };
  M.forEach(function (x) { x.lab = lab[x.uid] || ''; x.name = x.mine ? x.name : canN ? pubN(x.uid) : ''; delete x.uid; });
  var n2l = {}; ord.forEach(function (u) { if (u !== me.uid && nm[u]) n2l[nm[u]] = dn(u); }); for (var u4 in acl0) if (u4 !== me.uid && lab[u4] && acl0[u4].name) n2l[acl0[u4].name] = dn(u4);   // gas-1.005 修改者、意見的名字是股東的話換成代號（或 姓名（股東A））
  {
    var rn = function (s) { return n2l[s] || s; };
    for (var fk in F) { F[fk].by = rn(F[fk].by); F[fk].hist = (F[fk].hist || []).map(function (h) { return { v: h.v, by: rn(h.by), at: h.at }; }); }
    for (var ck in C) C[ck] = C[ck].map(function (x) { return { by: rn(x.by), t: x.t, at: x.at }; }); }
  var fin = shaGet_(A, 'fin', {}), fvalid = !!(fin.ver && fin.hash === shaHash_(A)), need = Object.keys(PX), okL = need.filter(function (u) { return fvalid && fin.ok && fin.ok[u]; });
  var fdone = fvalid && need.length > 0 && okL.length === need.length, VS = shaVs_(A); if (['locked', 'review', 'official'].indexOf(VS.st) >= 0) fdone = true;   // gas-1.007 全員鎖定後，老闆就能解開個資產生檔案
  var finO = fin.ver ? { ver: fin.ver, at: fin.at, by: fin.by, valid: fvalid, n: need.length, ok: okL.length, okL: okL.map(function (u) { return lab[u] || ''; }), mine: !!(fvalid && fin.ok && fin.ok[me.uid]), sh: !!PX[me.uid], done: fdone } : { sh: !!PX[me.uid] };
  var wr = (key && key.wraps) || {};
  for (var u in PX) { var x = PX[u], me2 = u === me.uid; P.push({ lab: lab[u] || '', mine: me2, name: me2 ? nm[u] || '' : canN ? pubN(u) : undefined, mask: me2 || (own && fdone) ? x.mask || {} : undefined, mx: !me2 && canN && !(own && fdone) ? x.mask || {} : undefined, has: !!x.enc,   // gas-1.005 mx：部份遮擋的個資，只給有填身分證字號的股東、老闆匯出第 N 版合約用（網頁上不顯示）
       at: me2 ? x.at || 0 : undefined, enc: own && fdone ? x.enc || '' : undefined }); }   // 網頁上不顯示別人的個資；加密資料只在確定版成立後給老闆
  var chk = ord.filter(function (u) { return PX[u] || (A['me:' + u] && Object.keys((A['me:' + u].v || {}).f || {}).length); }).map(function (u) {   // 填寫進度：每位股東 我的資料 8 項＋簽約個資 5 項
    var f = (A['me:' + u] && A['me:' + u].v && A['me:' + u].v.f) || {}, mk2 = (PX[u] && PX[u].mask) || {}, miss = [];
    SHA_ME_K.forEach(function (k) { if (!String(f[k] || '').trim()) miss.push(k); });
    [['p_name', mk2.name], ['p_id', mk2.id], ['p_bd', mk2.bd], ['p_addr', mk2.addr], ['p_tel', mk2.tel]].forEach(function (y) { var s = String(y[1] || ''); if (!s || s === '（不揭露）') miss.push(y[0]); });
    return { lab: lab[u] || '', mine: u === me.uid, n: 13 - miss.length, miss: miss }; });
  var lg = shaGet_(A, 'log', { L: [] }).L || [];
  // gas-1.007 版號、鎖定、律師審核、正式版檔案
  var SH = shaShs_(A, PP), bme = {}, bs = VS.base || null; if (bs) for (var bu in bs.me || {}) if (lab[bu]) bme[lab[bu]] = bs.me[bu];
  var FS = shaGet_(A, 'files', {}), myF = null, lawF = null, laws = [], acl9 = shaGet_(A, 'acl', {});
  for (var fid in FS) { if (FS[fid].k === 'off' && FS[fid].u === me.uid) myF = { fid: fid, id: FS[fid].id, no: FS[fid].no, n: FS[fid].n, lab: FS[fid].lab, at: FS[fid].at }; if (FS[fid].k === 'law' && own) lawF = { fid: fid, id: FS[fid].id, n: FS[fid].n }; }
  for (var la in acl9) if (acl9[la].kind === 'law') laws.push({ uid: la, name: acl9[la].name, at: acl9[la].at, by: acl9[la].by });
  var vsO = { n: VS.n, st: VS.st, label: shaLabel_(VS), lk: SH.map(function (u) { return { lab: lab[u] || '（未填）', on: !!VS.lk[u], mine: u === me.uid }; }), mine: !!VS.lk[me.uid], amSh: SH.indexOf(me.uid) >= 0,
    base: bs ? { at: bs.at, f: bs.f, me: bme } : null, rv: VS.rv || null, off: VS.off, myF: myF, lawF: lawF, laws: laws, tg: !!(tgMap_()[me.uid]) };
  if (myF) try { vsO.fr = frOne_(me.uid) !== 0; } catch (e) { vsO.fr = true; }   // 下載正式版的人：有沒有加官方帳號（密碼用官方帳號傳）
  var out = { vs: vsO, shs: own ? SH.map(function (u) { return { u: u, lab: lab[u] || '' }; }) : undefined, pdfN: Object.keys(shaGet_(A, 'pdfs', {})).filter(function (z) { return shaGet_(A, 'pdfs', {})[z].k === 'pdf'; }).length, me: { name: by, adm: adm, sh: PP['SHA_PII_' + me.uid] ? 1 : RL0[me.uid] ? RL0[me.uid].sh : undefined }, F: F, M: M, C: C, P: P, key: key && key.pub ? { pub: key.pub, wrap: own && fdone ? wr[me.uid] || '' : undefined, by: key.by, at: key.at } : null, own: own, fin: finO, clr: lg.filter(function (x) { return x.k === 'piiclear'; }).slice(-1)[0] || null, chk: chk, log: lg.slice(-300).reverse().map(function (x) { var y = { k: x.k, at: x.at, by: x.by, x: x.x };   // 股東一律顯示代號（股東A…）或 姓名（股東A）
    if (x.u && lab[x.u] && x.u !== me.uid) y.by = dn(x.u); else if (n2l[x.by]) y.by = n2l[x.by]; if (x.xu) y.x = dn(x.xu) || (own ? x.x : shaMaskN_(x.x)); return y; }) };
  if (adm) { var rq = shaGet_(A, 'req', {}), acl = shaGet_(A, 'acl', {}), inv = shaGet_(A, 'inv', {}), last = null;
    for (var t in inv) if (!last || inv[t].at > last.at) last = { exp: inv[t].exp, at: inv[t].at, by: inv[t].by };
    out.req = Object.keys(rq).map(function (u) { return { uid: u, name: own ? rq[u].name : shaMaskN_(rq[u].name), line: own ? rq[u].line : '', at: rq[u].at }; });   // gas-1.005 不是老闆：申請人只顯示姓＋○○、不顯示 LINE 名稱
    out.acl = Object.keys(acl).map(function (u) { return { uid: u, name: acl[u].kind === 'law' ? (own ? acl[u].name : '律師') : dn(u) || shaMaskN_(acl[u].name), line: '', at: acl[u].at, by: acl[u].by, kind: acl[u].kind || 'sh' }; });
    out.inv = last; }
  if (extra) for (var e in extra) out[e] = extra[e];
  return out;
}

/* ---------- 新主機的進出口 ---------- */
const J = (o, s) => new Response(JSON.stringify(o), { status: s || 200, headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' } });
let MEMC = null, TGC = null, IDC = new Map();
async function loadMembers(env) {
  if (env.SHA_TEST) return JSON.parse(env.TEST_MEMBERS || '{}');
  if (MEMC && MEMC.at > Date.now() - 60000) return MEMC.m;
  let list = null;
  try {   // v12：members 正本在 SHADB members 表；空/失敗才退公開 JSON、再退 KV 副本
    if (env.SHADB) { const q = await env.SHADB.prepare('SELECT j FROM members').all();
      const rows = (q.results || []).map(x => { try { return JSON.parse(x.j); } catch (e) { return null; } }).filter(x => x && x.uid);
      if (rows.length) list = rows; }
  } catch (e) {}
  if (!list) try { const r = await fetch('https://john7t.github.io/slowve/members.json?t=' + Date.now()); if (r.ok) { const j = await r.json(); list = Array.isArray(j) ? j : j.members; } } catch (e) {}
  if (!list) { const b = await env.COPY.get('file:/members.json'); if (b) { const j = JSON.parse(b); list = Array.isArray(j) ? j : j.members; } }
  if (!list) throw new Error('讀不到開通名單，請稍後再試');
  const m = {}; list.forEach(x => { if (x && x.uid && !x.stage) m[x.uid] = x; }); MEMC = { at: Date.now(), m }; return m;
}
async function loadTg(env) {
  if (env.SHA_TEST) return JSON.parse(env.TEST_TG || '{}');
  if (TGC && TGC.at > Date.now() - 300000) return TGC.m;
  const m = {}; try { const r = await env.BKDB.prepare("select j from rows where s='Telegram綁定' and (del is null or del=0) and r>1").all();
    for (const x of r.results || []) { try { const a = JSON.parse(x.j); if (a[0] && a[6] && /已綁定/.test(a[2] || '')) m[a[0]] = String(a[6]); } catch (e) {} } } catch (e) {}
  TGC = { at: Date.now(), m }; return m;
}
async function verifyId(env, t) {
  t = String(t || ''); if (!t) throw new Error('取不到 LINE 身分，請從 LINE 訊息重新打開');
  if (env.SHA_TEST) { const [uid, name] = t.split('|'); return { uid, name }; }
  const k = t.slice(-60), c = IDC.get(k); if (c && c.exp > Date.now()) return c.me;
  const r = await fetch('https://api.line.me/oauth2/v2.1/verify', { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: 'id_token=' + encodeURIComponent(t) + '&client_id=' + (env.LINE_CHANNEL_ID || '2011703958') });
  const j = await r.json().catch(() => ({}));
  if (!r.ok || !j.sub) throw new Error('LINE 登入驗證失敗，請重新登入（' + (j.error_description || j.error || r.status) + '）');
  const me = { uid: j.sub, name: j.name || '' }; IDC.set(k, { me, exp: Math.min(Date.now() + 3600e3, (j.exp || 0) * 1000) }); if (IDC.size > 500) IDC.clear(); return me;
}
async function friendOf(env, u) {
  if (env.SHA_TEST) { const f = JSON.parse(env.TEST_FR || '{}'); return f[u] === 0 ? 0 : 1; }
  try { const r = await fetch('https://api.line.me/v2/bot/profile/' + u, { headers: { Authorization: 'Bearer ' + env.LINE_MSG_TOKEN } }); return r.status === 200 ? 1 : r.status === 404 ? 0 : 1; } catch (e) { return 1; }
}
async function sendOut(env, out) {
  for (const x of out) {
    try {
      if (env.SHA_TEST) { await env.SHADB.prepare('insert into sha_test_out (j) values (?)').bind(JSON.stringify(x)).run(); continue; }
      if (x.tg) { const pl = { chat_id: x.tg, text: String(x.text).slice(0, 4000), disable_web_page_preview: true }; if (x.btn && x.btn.url) pl.reply_markup = { inline_keyboard: [[{ text: x.btn.text || '打開', url: x.btn.url }]] };
        await fetch('https://api.telegram.org/bot' + env.TG_BOT_TOKEN + '/sendMessage', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(pl) }); }
      else if (x.line) await fetch('https://api.line.me/v2/bot/message/push', { method: 'POST', headers: { 'content-type': 'application/json', Authorization: 'Bearer ' + env.LINE_MSG_TOKEN }, body: JSON.stringify({ to: x.line, messages: [x.obj || { type: 'text', text: String(x.text).slice(0, 4900) }] }) });
    } catch (e) { console.log('send ' + e.message); }
  }
}
const SQL = ['create table if not exists sha_kv (k text primary key, v text, at integer)', 'create table if not exists sha_prop (k text primary key, v text, exp integer)', 'create table if not exists sha_test_out (id integer primary key, j text)'];
let READY = false;
async function ready(env) { if (READY) return; await env.SHADB.batch(SQL.map(s => env.SHADB.prepare(s))); READY = true; }
export async function shaApi(req, env, ctx) {
  let body = {}; try { body = await req.json(); } catch (e) { return J({ ok: false, error: '格式不正確' }, 400); }
  try {
    await ready(env);
    if (env.SHA_TEST && body.op === 'dbgout') { const r = await env.SHADB.prepare('select j from sha_test_out order by id').all(); if (body.clr) await env.SHADB.prepare('delete from sha_test_out').run(); return J({ ok: true, out: r.results.map(x => JSON.parse(x.j)) }); }
    const me = await verifyId(env, body.idToken);
    const [M, TG, kv, pr] = await Promise.all([loadMembers(env), loadTg(env), env.SHADB.prepare('select k,v from sha_kv').all(), env.SHADB.prepare('select k,v,exp from sha_prop where exp is null or exp > ?').bind(Date.now()).all()]);
    const P = {}, C = {}, A = {};
    for (const x of pr.results) { if (x.k.startsWith('c:')) C[x.k.slice(2)] = { v: x.v, exp: x.exp }; else P[x.k] = x.v; }
    for (const x of kv.results) { try { A[x.k] = { v: JSON.parse(x.v) }; } catch (e) {} }
    const op = String(body.op || 'get'), m = M[me.uid];
    if (op === 'import') {   // 老闆從舊主機（GAS）搬資料過來
      if (!(m && adminOf_(m) === 'owner')) throw new Error('只有老闆可以搬移');
      if (P.MOVED && !body.again) throw new Error('已經搬過了');
      const rows = body.rows || {}, props = body.props || {}, st = [], now = Date.now();
      if (!body.again) st.push(env.SHADB.prepare('delete from sha_kv'), env.SHADB.prepare("delete from sha_prop where k not like 'c:%'"));
      for (const k in rows) st.push(env.SHADB.prepare('insert or replace into sha_kv (k,v,at) values (?,?,?)').bind(String(k), JSON.stringify(rows[k]), now));
      for (const k in props) if (/^SHA_(PII_|KEY$|SIG$|FP$)/.test(k)) st.push(env.SHADB.prepare('insert or replace into sha_prop (k,v,exp) values (?,?,null)').bind(k, String(props[k])));
      if (body.done) st.push(env.SHADB.prepare("insert or replace into sha_prop (k,v,exp) values ('MOVED',?,null)").bind(String(now)));
      for (let i = 0; i < st.length; i += 50) await env.SHADB.batch(st.slice(i, i + 50));
      return J({ ok: true, n: Object.keys(rows).length, moved: !!body.done });
    }
    if (!P.MOVED) return J({ ok: true, notyet: true });   // 還沒搬：網頁改連舊主機
    const fr = {}; const fs = (A.files && A.files.v) || {};
    if (Object.keys(fs).some(id => fs[id].k === 'off' && fs[id].u === me.uid)) fr[me.uid] = await friendOf(env, me.uid);
    if (op === 'resend' || op === 'issue') for (const id in fs) if (fs[id].u && fr[fs[id].u] === undefined) fr[fs[id].u] = await friendOf(env, fs[id].u);
    if (op === 'issue') for (const x of (body.list || []).slice(0, 30)) if (x && x.u && fr[x.u] === undefined) fr[x.u] = await friendOf(env, String(x.u));   // 發密碼前先知道誰沒加官方帳號
    CTX = { env, M, TG, FR: fr, P, C, A, out: [], kd: new Set(), pd: new Set(), cd: new Set(), del: [] };
    let out, c;
    try { out = sha_(body, me); } finally { c = CTX; CTX = null; }
    const st = [], now = Date.now();
    for (const k of c.kd) st.push(env.SHADB.prepare('insert or replace into sha_kv (k,v,at) values (?,?,?)').bind(k, JSON.stringify(c.A[k].v), now));
    for (const k of c.pd) st.push(k in c.P ? env.SHADB.prepare('insert or replace into sha_prop (k,v,exp) values (?,?,null)').bind(k, c.P[k]) : env.SHADB.prepare('delete from sha_prop where k=?').bind(k));
    for (const k of c.cd) st.push(c.C[k] ? env.SHADB.prepare('insert or replace into sha_prop (k,v,exp) values (?,?,?)').bind('c:' + k, c.C[k].v, c.C[k].exp) : env.SHADB.prepare('delete from sha_prop where k=?').bind('c:' + k));
    if (Math.random() < 0.05) st.push(env.SHADB.prepare("delete from sha_prop where k like 'c:%' and exp < ?").bind(now));
    for (let i = 0; i < st.length; i += 50) await env.SHADB.batch(st.slice(i, i + 50));
    if (c.del.length) ctx.waitUntil(Promise.all(c.del.map(id => env.SHA.delete('f:' + id).catch(() => {}))));
    if (c.out.length) { if (env.SHA_TEST) await sendOut(env, c.out); else ctx.waitUntil(sendOut(env, c.out)); }
    out.ok = true; out.ver = 'cf-sha-1'; return J(out);
  } catch (e) { return J({ ok: false, error: e.message }); }
}
// 檔案：通行碼先在新主機（D1）找，找不到再問舊主機（搬家前發的）
export async function shaFileTk(env, t) {
  await ready(env);
  const r = await env.SHADB.prepare('select v,exp from sha_prop where k=?').bind('c:shatk_' + t).first();
  if (r && r.exp > Date.now()) { let x = null; try { x = JSON.parse(r.v); } catch (e) {} if (x && x.fid) { if (x.m === 'put') await env.SHADB.prepare('delete from sha_prop where k=?').bind('c:shatk_' + t).run(); return { ok: true, fid: x.fid, m: x.m, del: [] }; } }
  if (env.SHA_TEST || !env.GAS_URL) return { ok: false };
  try { return await (await fetch(env.GAS_URL, { method: 'POST', headers: { 'content-type': 'text/plain' }, body: JSON.stringify({ action: 'shaTk', t }) })).json(); } catch (e) { return { ok: false }; }
}

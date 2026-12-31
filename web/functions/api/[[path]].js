// 플레이스 순위 관리 API (Cloudflare Pages Functions)
// 바인딩: DB(D1 newkick-place, 계정 포함), AUTH(D1 naver-check, 상위노출 대시보드. 계정 표가 비었을 때 한 번만 복사용으로 읽음), CAPS(KV, 캡처)
// 비밀값: INGEST_TOKEN(체크 봇 / 타이머용), SESSION_SECRET(로그인 쿠키 서명), GH_TOKEN(지금 체크 버튼 -> GitHub 실행)
const KEEP_DAYS = 400;           // 캡처 보관 일수 (1년 + 여유)
const SESSION_DAYS = 30;
const enc = new TextEncoder();

const j = (data, status = 200, headers = {}) =>
  new Response(JSON.stringify(data), { status, headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', ...headers } });
const bad = (msg, status = 400) => j({ error: msg }, status);
const kst = (d = 0) => new Date(Date.now() + 9 * 3600e3 + d * 864e5).toISOString().slice(0, 10);
const nowKst = () => new Date(Date.now() + 9 * 3600e3).toISOString().slice(0, 16).replace('T', ' ');
const b64u = buf => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const unb64u = s => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
const hex = buf => [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('');

function same(a, b) {
  a = String(a || ''); b = String(b || '');
  let r = a.length ^ b.length;
  for (let i = 0; i < Math.max(a.length, b.length); i++) r |= (a.charCodeAt(i) || 0) ^ (b.charCodeAt(i) || 0);
  return r === 0 && a.length > 0;
}
async function hmac(secret, msg) {
  const k = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return b64u(await crypto.subtle.sign('HMAC', k, enc.encode(msg)));
}
// 상위노출 대시보드와 같은 비밀번호 방식 (계정 공유)
async function hashPw(pw, saltHex, iter) {
  const salt = Uint8Array.from(saltHex.match(/../g), h => parseInt(h, 16));
  const key = await crypto.subtle.importKey('raw', enc.encode(pw), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: iter }, key, 256);
  return hex(bits);
}
async function checkPw(pw, stored) {
  const [, iter, salt, h] = String(stored).split('$');
  if (!salt) return false;
  return same(await hashPw(pw, salt, +iter), h);
}
const PW_ITER = 20000;   // 상위노출과 같은 방식 (무료 플랜 CPU 제한)
async function makePw(pw) {
  const salt = hex(crypto.getRandomValues(new Uint8Array(16)));
  return `pbkdf2$${PW_ITER}$${salt}$${await hashPw(pw, salt, PW_ITER)}`;
}
const STAFF = ['admin', 'editor'];   // admin = 관리자 (모든 기능 + 계정 관리) / editor = 편집자 (계정 관리 제외)
// 이 사이트 전용 계정 표. 비어 있으면 상위노출 관리자·편집자 계정을 같은 번호·아이디·비밀번호로 한 번 복사 (기존 로그인 유지)
let usersReady = false;
async function ensureUsers(env) {
  if (usersReady) return;
  const n = (await env.DB.prepare('SELECT COUNT(*) n FROM users').first()).n;
  if (!n && env.AUTH) {
    const { results } = await env.AUTH.prepare("SELECT id, login, name, role, pw, active FROM users WHERE role IN ('admin','editor')").all();
    if (results.length) await env.DB.batch(results.map(u => env.DB.prepare('INSERT OR IGNORE INTO users (id, login, name, role, pw, active) VALUES (?,?,?,?,?,?)')
      .bind(u.id, u.login, u.name || '', u.role, u.pw, u.active ? 1 : 0)));
  }
  usersReady = true;
}
async function makeSession(env, u) {
  const p = b64u(enc.encode(JSON.stringify({ u: u.id, l: u.login, e: Date.now() + SESSION_DAYS * 864e5 })));
  return `${p}.${await hmac(env.SESSION_SECRET, p)}`;
}
async function readSession(req, env) {
  const m = (req.headers.get('cookie') || '').match(/(?:^|;\s*)ps=([^;]+)/);
  if (!m || !env.SESSION_SECRET) return null;
  const [p, sig] = m[1].split('.');
  if (!p || !sig || !same(sig, await hmac(env.SESSION_SECRET, p))) return null;
  try {
    const s = JSON.parse(new TextDecoder().decode(unb64u(p)));
    if (s.e < Date.now()) return null;
    const u = await env.DB.prepare('SELECT id, login, name, role, active FROM users WHERE id=?').bind(s.u).first();
    return u && u.login === s.l && u.active && STAFF.includes(u.role) ? u : null;   // 계정 관리에서 중지하면 즉시 차단
  } catch { return null; }
}
const cookie = (v, age) => `ps=${v}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${age}`;
async function logEv(env, req, login, action, detail) {
  try {
    await env.DB.prepare('INSERT INTO logs (login, action, detail, ip) VALUES (?,?,?,?)')
      .bind(login || null, action, detail == null ? null : String(detail).slice(0, 300), req.headers.get('cf-connecting-ip') || null).run();
  } catch {}
}

// ---------- 플레이스 링크 -> ID ----------
const idFromUrl = s => (String(s).match(/place(?:\.naver\.com)?\/(?:[a-z]+\/)?(\d{5,})/i) || String(s).match(/[?&](?:id|placeId)=(\d{5,})/) || [])[1] || null;
async function resolvePlace(link) {
  link = String(link || '').trim();
  if (/^\d{5,}$/.test(link)) return link;
  let id = idFromUrl(link);
  if (id) return id;
  let u = link;
  for (let i = 0; i < 4 && /^https?:\/\//.test(u); i++) {
    const r = await fetch(u, { redirect: 'manual', headers: { 'User-Agent': 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1' } });
    const loc = r.headers.get('location');
    if (!loc) break;
    u = new URL(loc, u).toString();
    id = idFromUrl(u);
    if (id) return id;
  }
  return null;
}

// ---------- GitHub 실행 ----------
async function dispatch(env, inputs) {
  if (!env.GH_TOKEN || !env.GH_REPO) return { ok: false, reason: 'GH_TOKEN 설정 전이에요' };
  const r = await fetch(`https://api.github.com/repos/${env.GH_REPO}/actions/workflows/place-check.yml/dispatches`, {
    method: 'POST',
    headers: { Authorization: 'Bearer ' + env.GH_TOKEN, Accept: 'application/vnd.github+json', 'User-Agent': 'newkick-place', 'X-GitHub-Api-Version': '2022-11-28', 'content-type': 'application/json' },
    body: JSON.stringify({ ref: 'main', inputs }),
  });
  return { ok: r.status === 204, reason: r.status === 204 ? '' : 'GitHub ' + r.status + ' ' + (await r.text()).slice(0, 120) };
}
const pending = async env => (await env.DB.prepare(
  `SELECT COUNT(*) n FROM items i JOIN companies c ON c.slug=i.company WHERE i.active=1 AND c.active=1 AND (i.cycle_from IS NULL OR i.cycle_from<='${kst()}')
   AND NOT EXISTS (SELECT 1 FROM checks k WHERE k.item_id=i.id AND k.date=? AND k.in_top IS NOT NULL)`).bind(kst()).first()).n;

// ---------- 오후 4시 재체크 ----------
// 대상 = 추적 중 + 오늘 아침 체크로 목표를 채워 마감된 항목 (마감 보고에 최종 순위를 쓰기 위해)
const PM_WHERE = "c.active=1 AND (i.cycle_from IS NULL OR i.cycle_from<=?1) AND (i.active=1 OR (i.close_kind='done' AND i.closed_at=?1))";
const pmTargets = async env => (await env.DB.prepare(`SELECT COUNT(*) n FROM items i JOIN companies c ON c.slug=i.company WHERE ${PM_WHERE}`).bind(kst()).first()).n;
const pmDone = async env => !!(await env.DB.prepare("SELECT 1 FROM runs WHERE date=? AND slot='afternoon' AND status='done' AND at>=? LIMIT 1").bind(kst(), kst() + ' 15:55').first());
const isPmTime = () => nowKst().slice(11) >= '15:55';
const isAmTime = () => nowKst().slice(11) >= '07:00' && nowKst().slice(11) < '12:00';
const addRun = (env, slot, status, detail) => env.DB.prepare('INSERT INTO runs (date, slot, status, detail, at) VALUES (?,?,?,?,?)').bind(kst(), slot, status, String(detail || '').slice(0, 300), nowKst()).run();

// ---------- 카카오톡 '나와의 채팅' (연결 정보는 암호화해서 보관) ----------
const plusDay = (d, n) => new Date(Date.parse(d + 'T00:00:00Z') + n * 864e5).toISOString().slice(0, 10);
const dow = d => new Date(d + 'T00:00:00Z').getUTCDay();
const mdk = d => `${+d.slice(5, 7)}/${+d.slice(8, 10)}`;
async function vaultKey(env) {
  return crypto.subtle.importKey('raw', await crypto.subtle.digest('SHA-256', enc.encode('vault:' + env.SESSION_SECRET)), 'AES-GCM', false, ['encrypt', 'decrypt']);
}
async function vaultGet(env, k) {
  const r = await env.DB.prepare('SELECT v FROM vault WHERE k=?').bind(k).first();
  if (!r) return null;
  const [iv, ct] = r.v.split('.');
  return JSON.parse(new TextDecoder().decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64u(iv) }, await vaultKey(env), unb64u(ct))));
}
async function vaultPut(env, k, obj) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, await vaultKey(env), enc.encode(JSON.stringify(obj)));
  await env.DB.prepare('INSERT INTO vault (k, v, at) VALUES (?,?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v, at=excluded.at').bind(k, b64u(iv) + '.' + b64u(ct), nowKst()).run();
}
async function kakaoRefresh(env, s) {
  const r = await fetch('https://kauth.kakao.com/oauth/token', { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded;charset=utf-8' },
    body: new URLSearchParams({ grant_type: 'refresh_token', client_id: s.rest_api_key, client_secret: s.client_secret, refresh_token: s.refresh_token }).toString() });
  const d = await r.json().catch(() => ({}));
  if (!d.access_token) throw new Error('카카오 연결 갱신 실패 ' + r.status + ' ' + (d.error_code || d.error || ''));
  s.access_token = d.access_token; s.access_expires_at = Date.now() + d.expires_in * 1000;
  if (d.refresh_token) { s.refresh_token = d.refresh_token; s.refresh_expires_at = Date.now() + d.refresh_token_expires_in * 1000; }
  await vaultPut(env, 'kakao', s);
  return s;
}
async function kakaoToken(env) {
  const s = await vaultGet(env, 'kakao');
  if (!s) throw new Error('카카오톡 연결 전');
  return (!s.access_token || Date.now() > s.access_expires_at - 600000 ? await kakaoRefresh(env, s) : s).access_token;
}
// 연결이 끊기지 않도록 만료 25일 전부터 자동 연장
async function kakaoKeep(env) {
  const s = await vaultGet(env, 'kakao');
  if (s && s.refresh_expires_at && s.refresh_expires_at - Date.now() < 25 * 864e5) await kakaoRefresh(env, s);
}
async function kakaoSend(token, tmpl) {
  const r = await fetch('https://kapi.kakao.com/v2/api/talk/memo/default/send', { method: 'POST',
    headers: { Authorization: 'Bearer ' + token, 'content-type': 'application/x-www-form-urlencoded;charset=utf-8' }, body: new URLSearchParams({ template_object: JSON.stringify(tmpl) }).toString() });
  if (r.status !== 200) throw new Error('카카오톡 발송 실패 ' + r.status + ' ' + (await r.text()).slice(0, 120));
}

// ---------- 마감 보고 ----------
// 공휴일 (우주항공청 2027년 월력요항, 대체공휴일 포함). 임시공휴일과 다음 해 공휴일은 공개 달력에서 하루 한 번 받아 더함
const HOLIDAYS = ['2027-01-01', '2027-02-06', '2027-02-07', '2027-02-08', '2027-02-09', '2027-03-01', '2027-05-01', '2027-05-03', '2027-05-05', '2027-05-13', '2027-06-06',
  '2027-07-17', '2027-07-19', '2027-08-15', '2027-08-16', '2027-09-14', '2027-09-15', '2027-09-16', '2027-10-03', '2027-10-04', '2027-10-09', '2027-10-11', '2027-12-25', '2027-12-27'];
async function holidays(env) {
  let c = await vaultGet(env, 'holidays').catch(() => null);
  if (!c || Date.now() - c.at > 864e5) {
    try {   // 받지 못하면 저장해 둔 목록과 위 목록을 그대로 사용
      const r = await fetch('https://holidays.hyunbin.page/basic.json', { signal: AbortSignal.timeout(5000) });
      const all = await r.json(), y = +kst().slice(0, 4), days = [];
      for (const k of [y, y + 1]) {
        const d = Object.keys(all[k] || {}).filter(x => /^\d{4}-\d{2}-\d{2}$/.test(x));
        if (d.length >= 10 && d.length <= 40) days.push(...d);
      }
      if (days.length) { c = { at: Date.now(), days }; await vaultPut(env, 'holidays', c); }
    } catch (e) { /* 다음 실행 때 다시 시도 */ }
  }
  return new Set([...HOLIDAYS, ...(c ? c.days : [])]);
}
const isBiz = (d, hol) => dow(d) !== 0 && dow(d) !== 6 && !hol.has(d);
// 보고 보내는 날 = 마감일 직전 영업일
function sendDay(close, hol) {
  let d = plusDay(close, -1);
  for (let n = 0; n < 20 && !isBiz(d, hol); n++) d = plusDay(d, -1);
  return d;
}
// 문구 1건에 최근 캡처 버튼을 붙임 (200자 넘으면 문구만 나눔). 순위와 캡처는 자동 체크로 실제 확인한 기록만 사용
async function buildReport(env, origin, it, date) {
  const today = kst(), url = `${origin}/c/${it.company}`;
  const c = await env.DB.prepare("SELECT date, rank, in_top, cap_key, at FROM checks WHERE item_id=? AND in_top IS NOT NULL AND COALESCE(source,'') NOT LIKE 'staff:%' AND COALESCE(source,'') NOT LIKE 'fill:%' ORDER BY date DESC LIMIT 1").bind(it.id).first();
  const day = '일월화수목금토'[dow(date)] + '요일', wd = dow(date);
  const near = date === plusDay(today, 1) && wd !== 0 && wd !== 6;   // 평일 하루 전이면 '내일'
  const week = date <= plusDay(today, (7 - dow(today)) % 7) ? '이번 주' : '다음 주';   // 일요일까지 이번 주
  const rank = !c ? '확인 전' : (c.in_top ? c.rank + '위' : it.top_n + '위 밖') + (c.date === today ? '' : ` (${mdk(c.date)} 기준)`);
  const head = `안녕하세요,\n\n${it.keyword} 네이버 플레이스 상위노출이 ` + (date < today
    ? `${day}(${mdk(date)})에 마감되었습니다. 연장 여부를 회신 주시면 바로 이어서 집행하겠습니다.`
    : `${date === today ? `오늘(${mdk(date)})` : near ? `내일(${mdk(date)})` : `${week} ${day}(${mdk(date)})에`} 마감될 예정입니다. 연장 여부를 미리 회신 주시면 ${mdk(plusDay(date, 1))}부터 공백 없이 이어서 집행하겠습니다.`);
  const tail = `- 현재 순위: ${rank}\n- 대시보드: ${url}\n\n감사합니다!`;
  const full = head + '\n\n' + tail;
  return { texts: full.length <= 200 ? [full] : [head, tail], url, cap: c && c.cap_key ? `${origin}/api/cap/${c.cap_key}` : null,
    capTitle: `${it.company_name} · ${it.keyword} ${rank}`, capDesc: c && c.at ? `${mdk(c.at.slice(0, 10))} ${c.at.slice(11)} 캡처` : '' };
}
async function sendReport(env, m, prefix = '') {
  const token = await kakaoToken(env), link = { web_url: m.url, mobile_web_url: m.url };
  // 문구와 캡처를 한 메시지로 (카카오톡은 이미지가 있으면 글이 4줄까지만 보여서, 캡처는 버튼으로 붙임)
  const cl = m.cap && { web_url: m.cap, mobile_web_url: m.cap };
  const buttons = [...(cl ? [{ title: '캡처 보기', link: cl }] : []), { title: '대시보드 보기', link }];
  for (const [n, text] of m.texts.entries()) await kakaoSend(token, { object_type: 'text', text: n ? text : prefix + text, link, ...(n === m.texts.length - 1 ? { buttons } : { button_title: '대시보드 보기' }) });
}
const REPORT_COLS = "i.id, i.company, i.keyword, i.top_n, i.target, i.cycle_from, i.closed_at, i.round, c.name company_name";
// 마감일 직전 영업일에 미리 (주말·공휴일에는 보내지 않음). am = 오전 발송: 오늘 오전 체크에서 노출이 확인된 항목만, 나머지는 오후 재체크 뒤 / 미리 못 보낸 채 마감된 건은 다음 영업일에 바로
async function dueReports(env, am = false) {
  const DB = env.DB, today = kst(), hol = await holidays(env), out = [];
  if (!isBiz(today, hol)) return out;
  const { results: closed } = await DB.prepare(`SELECT ${REPORT_COLS} FROM items i JOIN companies c ON c.slug=i.company
    WHERE i.close_kind='done' AND i.closed_at>=? AND i.closed_at<=? AND c.active=1
    AND NOT EXISTS (SELECT 1 FROM reports r WHERE r.item_id=i.id AND r.close_date=i.closed_at AND r.status='sent')
    AND NOT EXISTS (SELECT 1 FROM items x WHERE x.company=i.company AND x.keyword=i.keyword AND x.place_id=i.place_id AND x.round>i.round)`).bind(plusDay(today, -7), today).all();
  for (const it of closed) out.push({ it, date: it.closed_at });
  const { results: act } = await DB.prepare(`SELECT ${REPORT_COLS}, (SELECT COUNT(*) FROM checks k WHERE k.item_id=i.id AND k.in_top=1 AND k.date>=COALESCE(i.cycle_from,'0000')) done
    FROM items i JOIN companies c ON c.slug=i.company WHERE i.active=1 AND c.active=1${am ? ' AND EXISTS (SELECT 1 FROM checks t WHERE t.item_id=i.id AND t.date=? AND t.in_top=1)' : ''}`).bind(...(am ? [today] : [])).all();
  for (const it of act) {
    const left = it.target - it.done;   // 오늘 체크까지 반영한 남은 노출일 = 마감까지 남은 날
    const date = plusDay(today, left);
    if (left < 1 || sendDay(date, hol) !== today) continue;
    if (!(await DB.prepare("SELECT 1 FROM reports WHERE item_id=? AND close_date=? AND status='sent'").bind(it.id, date).first())) out.push({ it, date });
  }
  return out;
}
async function reportPlan(env) {
  const today = kst(), hol = await holidays(env);
  const { results } = await env.DB.prepare(`SELECT i.id, i.keyword, i.target, c.name company_name, (SELECT COUNT(*) FROM checks k WHERE k.item_id=i.id AND k.in_top=1 AND k.date>=COALESCE(i.cycle_from,'0000')) done,
    EXISTS (SELECT 1 FROM checks k WHERE k.item_id=i.id AND k.date=? AND k.in_top IS NOT NULL) today_done FROM items i JOIN companies c ON c.slug=i.company WHERE i.active=1 AND c.active=1 ORDER BY i.id`).bind(today).all();
  return results.map(i => { const close = plusDay(today, i.target - i.done - (i.today_done ? 0 : 1)); return { item: i.id, name: i.company_name + ' ' + i.keyword, close, send: sendDay(close, hol) }; });
}
async function sendReports(env, origin, am = false) {
  const due = await dueReports(env, am), res = { sent: 0, failed: 0, errors: [] };
  for (const { it, date } of due) {
    // 같은 마감일 보고는 한 번만 (동시에 실행돼도 먼저 잡은 쪽만 발송)
    const stale = new Date(Date.now() + 9 * 3600e3 - 15 * 60e3).toISOString().slice(0, 16).replace('T', ' ');
    const got = await env.DB.prepare(`INSERT INTO reports (item_id, close_date, status, at) VALUES (?,?,'sending',?)
      ON CONFLICT(item_id, close_date) DO UPDATE SET status='sending', at=excluded.at WHERE reports.status='failed' OR (reports.status='sending' AND reports.at<?)`).bind(it.id, date, nowKst(), stale).run();
    if (!got.meta.changes) continue;
    const label = `${it.company_name} ${it.keyword} ${mdk(date)} 마감`;
    try {
      await sendReport(env, await buildReport(env, origin, it, date));
      await env.DB.prepare("UPDATE reports SET status='sent', at=? WHERE item_id=? AND close_date=?").bind(nowKst(), it.id, date).run();
      await addRun(env, 'report', 'done', label + ' 카톡 발송');
      res.sent++;
    } catch (e) {
      const msg = String(e && e.message || e).slice(0, 150);
      await env.DB.prepare("UPDATE reports SET status='failed', at=? WHERE item_id=? AND close_date=?").bind(nowKst(), it.id, date).run();
      await addRun(env, 'report', 'failed', label + ' · ' + msg);
      res.failed++; res.errors.push(msg);
    }
  }
  return res;
}

// ---------- 체크 봇 / 타이머 (INGEST_TOKEN) ----------
async function ingest(p, req, env, url) {
  const tok = (req.headers.get('authorization') || '').replace(/^Bearer\s+/i, '');
  if (!env.INGEST_TOKEN || !same(tok, env.INGEST_TOKEN)) return bad('토큰이 올바르지 않습니다', 401);
  const DB = env.DB;

  if (p === 'ingest/cron' && req.method === 'POST') {          // 오전 7시 타이머 (newkick-cron)
    const slot = url.searchParams.get('slot') || 'morning';
    if (slot === 'afternoon' || slot === 'afternoon-verify') {   // 16:00 재체크 / 16:35 점검 (재체크가 끝나지 않았을 때만 다시 실행)
      const n = await pmTargets(env);
      if (!n || (slot === 'afternoon-verify' && await pmDone(env))) return j({ ok: true, skip: true });
      const d = await dispatch(env, { slot: 'afternoon', ids: '', force: 'true' });
      await addRun(env, 'cron:' + slot, d.ok ? 'started' : 'failed', d.ok ? `대상 ${n}건` : d.reason);
      return j({ ok: d.ok, pending: n, reason: d.reason });
    }
    if (slot === 'report' || slot === 'report-final') {   // 17:05 / 17:35 보고 점검 (재체크 직후 이미 보냈으면 할 일 없음)
      await kakaoKeep(env).catch(e => addRun(env, 'report', 'failed', String(e && e.message || e)));
      if (slot === 'report' && !(await pmDone(env))) return j({ ok: true, wait: true });
      return j({ ok: true, ...(await sendReports(env, url.origin)) });
    }
    const n = await pending(env);
    if (!n) { await DB.prepare('INSERT INTO runs (date, slot, status, detail, at) VALUES (?,?,?,?,?)').bind(kst(), 'cron:' + slot, 'skip', '오늘 체크 완료', nowKst()).run(); return j({ ok: true, skip: true, ...(isAmTime() ? { report: await sendReports(env, url.origin, true) } : {}) }); }   // 07:40 점검 때 오전 보고가 빠졌으면 다시 발송
    const d = await dispatch(env, { slot, ids: '', force: 'false' });
    await DB.prepare('INSERT INTO runs (date, slot, status, detail, at) VALUES (?,?,?,?,?)').bind(kst(), 'cron:' + slot, d.ok ? 'started' : 'failed', d.ok ? `대상 ${n}건` : d.reason, nowKst()).run();
    return j({ ok: d.ok, pending: n, reason: d.reason });
  }
  if (p === 'ingest/items') {                                   // 체크할 항목
    const ids = (url.searchParams.get('ids') || '').split(',').map(Number).filter(Boolean);
    const force = url.searchParams.get('force') === '1';
    if (url.searchParams.get('slot') === 'afternoon' && !ids.length) {
      const { results } = await DB.prepare(`SELECT i.id, i.keyword, i.place_id, i.place_name, i.top_n, c.name company_name FROM items i JOIN companies c ON c.slug=i.company WHERE ${PM_WHERE} ORDER BY i.id`).bind(kst()).all();
      return j({ date: kst(), items: results });
    }
    let sql = `SELECT i.id, i.keyword, i.place_id, i.place_name, i.top_n, c.name company_name FROM items i JOIN companies c ON c.slug=i.company
      WHERE c.active=1`;
    const a = [];
    if (ids.length) sql += ` AND i.id IN (${ids.map(() => '?').join(',')})`, a.push(...ids);
    else sql += ' AND (i.cycle_from IS NULL OR i.cycle_from<=?)', a.push(kst());   // 시작일 전 항목 제외
    if (!(ids.length && force)) sql += ' AND i.active=1';   // 마감 항목도 번호 지정 + 강제 체크면 확인 가능 (보고용)
    if (!force) sql += ' AND NOT EXISTS (SELECT 1 FROM checks k WHERE k.item_id=i.id AND k.date=? AND k.in_top IS NOT NULL)', a.push(kst());
    const { results } = await DB.prepare(sql + ' ORDER BY i.id').bind(...a).all();
    return j({ date: kst(), items: results });
  }
  if (p === 'ingest/cap' && req.method === 'PUT') {
    const key = url.searchParams.get('key') || '';
    if (!/^cap\/\d{4}-\d{2}-\d{2}\/[\w-]+\.(jpg|png)$/.test(key)) return bad('잘못된 키');
    await env.CAPS.put(key, await req.arrayBuffer(), { expirationTtl: KEEP_DAYS * 86400, metadata: { ct: key.endsWith('png') ? 'image/png' : 'image/jpeg' } });
    return j({ ok: true });
  }
  if (p === 'ingest/result' && req.method === 'POST') {
    const b = await req.json();
    const d = kst();
    const ex = await DB.prepare('SELECT in_top, rank FROM checks WHERE item_id=? AND date=?').bind(+b.item_id, d).first();
    if (ex && ex.in_top !== null && b.error) return j({ ok: true, kept: true });   // 오늘 정상 기록이 있으면 오류로 덮지 않음
    // 오후 재체크는 미노출 -> 노출, 또는 더 높은 순위일 때만 반영. 아니면 오전 기록·캡처를 그대로 둠
    if (b.slot === 'afternoon' && ex && ex.in_top !== null && !(b.in_top && (!ex.in_top || ex.rank === null || b.rank < ex.rank))) {
      if (b.cap_key) await env.CAPS.delete(b.cap_key).catch(() => {});
      return j({ ok: true, kept: true });
    }
    await DB.prepare(`INSERT INTO checks (item_id, date, rank, in_top, top_list, ads, cap_key, error, source, at) VALUES (?,?,?,?,?,?,?,?,?,?)
      ON CONFLICT(item_id, date) DO UPDATE SET rank=excluded.rank, in_top=excluded.in_top, top_list=excluded.top_list, ads=excluded.ads,
      cap_key=COALESCE(excluded.cap_key, checks.cap_key), error=excluded.error, source=excluded.source, at=excluded.at`)
      .bind(+b.item_id, d, b.rank ?? null, b.error ? null : (b.in_top ? 1 : 0), JSON.stringify(b.top_list || []), b.ads || 0, b.cap_key || null, b.error || null, b.source || null, nowKst()).run();
    if (b.place_name) await DB.prepare("UPDATE items SET place_name=? WHERE id=? AND (place_name IS NULL OR place_name='' OR place_name<>?)").bind(b.place_name, +b.item_id, b.place_name).run();
    // 목표 노출일(기본 25일)을 채우면 자동 마감
    let closed = false;
    if (!b.error && b.in_top) {
      const it = await DB.prepare('SELECT target, cycle_from FROM items WHERE id=?').bind(+b.item_id).first();
      const cnt = (await DB.prepare('SELECT COUNT(*) n FROM checks WHERE item_id=? AND in_top=1 AND date>=?').bind(+b.item_id, it?.cycle_from || '0000').first()).n;
      if (it && it.target && cnt >= it.target) {
        await DB.prepare("UPDATE items SET active=0, closed_at=?, close_kind='done' WHERE id=? AND active=1").bind(d, +b.item_id).run();
        closed = true;
      }
    }
    return j({ ok: true, closed, applied: true });
  }
  if (p === 'ingest/run' && req.method === 'POST') {
    const b = await req.json();
    await DB.prepare('INSERT INTO runs (date, slot, status, detail, at) VALUES (?,?,?,?,?)').bind(kst(), b.slot || 'run', b.status || 'done', String(b.detail || '').slice(0, 300), nowKst()).run();
    if (b.slot === 'afternoon' && b.status !== 'failed' && isPmTime()) return j({ ok: true, report: await sendReports(env, url.origin) });   // 오전·오후 체크가 모두 끝나면 바로 마감 보고
    if (b.slot !== 'afternoon' && isAmTime()) return j({ ok: true, report: await sendReports(env, url.origin, true) });   // 오전 체크에서 노출이 확인된 항목은 바로 마감 보고
    return j({ ok: true });
  }
  return bad('없는 경로', 404);
}

// ---------- 화면 데이터 ----------
async function adminData(env, days) {
  const DB = env.DB, since = kst(-days);
  const [co, it, ck, rn] = await Promise.all([
    DB.prepare('SELECT slug, name, memo, active FROM companies ORDER BY name').all(),
    DB.prepare(`SELECT i.*, (SELECT COUNT(*) FROM checks k WHERE k.item_id=i.id AND k.in_top=1 AND k.date>=COALESCE(i.cycle_from,'0000') AND k.date<=COALESCE(i.closed_at,'9999')) done
      FROM items i ORDER BY i.active DESC, i.company, i.id`).all(),
    DB.prepare('SELECT item_id, date, rank, in_top, top_list, ads, cap_key, error, source, at FROM checks WHERE date>=? ORDER BY date').bind(since).all(),
    DB.prepare('SELECT date, slot, status, detail, at FROM runs ORDER BY id DESC LIMIT 12').all(),
  ]);
  return { today: kst(), now: nowKst(), companies: co.results, items: it.results, checks: ck.results.map(c => ({ ...c, top_list: JSON.parse(c.top_list || '[]') })), runs: rn.results };
}
async function clientData(env, slug, days) {
  const DB = env.DB;
  const co = await DB.prepare('SELECT slug, name FROM companies WHERE slug=? AND active=1').bind(slug).first();
  if (!co) return null;
  const { results: items } = await DB.prepare('SELECT id, keyword, place_id, place_name, place_url, top_n, target, cycle_from, round, closed_at, close_kind, active FROM items WHERE company=? ORDER BY active DESC, id').bind(slug).all();
  const ids = items.map(i => i.id);
  const checks = ids.length ? (await DB.prepare(`SELECT item_id, date, rank, in_top, top_list, cap_key, at, CASE WHEN source LIKE 'staff:%' THEN 1 ELSE 0 END staff FROM checks WHERE date>=? AND in_top IS NOT NULL AND item_id IN (${ids.map(() => '?').join(',')}) ORDER BY date`)
    .bind(kst(-days), ...ids).all()).results : [];
  for (const c of checks) c.top_list = JSON.parse(c.top_list || '[]');
  // 회차별 노출일 수 (그래프 기간과 상관없이 전체 집계)
  for (const i of items) i.done = (await DB.prepare('SELECT COUNT(*) n FROM checks WHERE item_id=? AND in_top=1 AND date>=? AND date<=?').bind(i.id, i.cycle_from || '0000', i.closed_at || '9999').first()).n;   // 마감 후 확인 기록은 노출일에 더하지 않음
  return { today: kst(), company: co, items, checks };
}

// ---------- 라우터 ----------
export async function onRequest({ request: req, env }) {
  const url = new URL(req.url);
  const p = url.pathname.replace(/^\/api\/?/, '').replace(/\/+$/, '');
  const m = req.method;
  try {
    if (p.startsWith('ingest/')) return await ingest(p, req, env, url);
    await ensureUsers(env);

    if (p === 'login' && m === 'POST') {
      const b = await req.json().catch(() => ({}));
      const login = String(b.login || '').trim();
      const u = await env.DB.prepare('SELECT * FROM users WHERE login=? AND active=1').bind(login).first();
      if (!u || !STAFF.includes(u.role) || !(await checkPw(String(b.password || ''), u.pw))) {
        await logEv(env, req, login.slice(0, 60), 'login_fail', null);
        await new Promise(r => setTimeout(r, 800));
        return bad(u && !STAFF.includes(u.role) ? '관리자 계정만 사용할 수 있어요' : '아이디 또는 비밀번호가 맞지 않습니다', 401);
      }
      await logEv(env, req, u.login, 'login', null);
      await env.DB.prepare('UPDATE users SET last_login=? WHERE id=?').bind(nowKst(), u.id).run();
      return j({ ok: true }, 200, { 'set-cookie': cookie(await makeSession(env, u), SESSION_DAYS * 86400) });
    }
    if (p === 'logout') return j({ ok: true }, 200, { 'set-cookie': cookie('', 0) });

    // 바이럴 월 완료 보고를 내 카톡으로 (바이럴 서버가 호출). 요청 내용은 믿지 않고, 서명된 링크로 바이럴 서버에 다시 물어 '발송 대기'인 건만 한 번 보냄
    if (p === 'hook/viral-report' && m === 'POST') {
      const b = await req.json().catch(() => ({})), k = String(b.k || ''), V = 'https://newkick-viral.pages.dev';
      if (!/^[a-z0-9]{3,20}\.\d{4}-\d{2}\.[\w-]{16}$/.test(k)) return bad('잘못된 요청이에요');
      const r = await fetch(V + '/api/report_msg?k=' + encodeURIComponent(k)), d = await r.json().catch(() => ({}));
      const link = (String(d.text || '').match(/https:\/\/newkick-viral\.pages\.dev\/b\/[\w-]+/) || [])[0];
      if (r.status !== 200 || !d.send || !link) return bad('보낼 보고가 없어요', 409);
      const id = 'viral:' + k.split('.').slice(0, 2).join('.') + ':' + d.send;      // 같은 달 같은 차수는 한 번만
      const got = await env.DB.prepare("INSERT OR IGNORE INTO vault (k, v, at) VALUES (?,'sent',?)").bind(id, nowKst()).run();
      if (!got.meta.changes) return j({ ok: true, already: true });
      const n = x => Math.min(Math.max(parseInt(x) || 0, 0), 999), copy = V + '/msg?k=' + k, L = u => ({ web_url: u, mobile_web_url: u });
      try {
        await kakaoSend(await kakaoToken(env), { object_type: 'text', link: L(copy), buttons: [{ title: '전체 문구 복사', link: L(copy) }, { title: '보고서 보기', link: L(link) }],
          text: `[NEWKICK] ${String(d.name).slice(0, 40)} ${+String(d.month).slice(5)}월 ${n(b.total)}건 완료\n5위 이내 ${n(b.hit)}건${n(b.redo) ? `\n재작업 예정 ${n(b.redo)}건 있어요. 전달 전 확인해 주세요` : ''}` });
      } catch (e) { await env.DB.prepare('DELETE FROM vault WHERE k=?').bind(id).run(); throw e; }
      await addRun(env, 'viral-report', 'done', d.name + ' ' + d.month + ' 카톡 발송');
      return j({ ok: true });
    }

    // 연장근로 메일 서버(newkick-overtime)의 알림을 내 카톡으로. 토큰은 해시만 두고 비교하며, 문구(직원 정보)는 기록하지 않음
    if (p === 'hook/overtime' && m === 'POST') {
      const t = (req.headers.get('authorization') || '').replace(/^Bearer /, '');
      if (!same(hex(await crypto.subtle.digest('SHA-256', enc.encode(t))), '4b7f542913196d9762ced351edbf7689f0ff77feada9340c793ae842cdcecbe2')) return bad('권한이 없어요', 401);
      const b = await req.json().catch(() => ({}));
      if (b.check) {                                      // 발송 없이 연결 점검 + 만료일 (키 값은 돌려주지 않음)
        const r = await fetch('https://kapi.kakao.com/v1/user/access_token_info', { headers: { Authorization: 'Bearer ' + await kakaoToken(env) } }), s = await vaultGet(env, 'kakao');
        return j({ ok: r.status === 200, expires: s && s.refresh_expires_at ? new Date(s.refresh_expires_at + 9 * 3600e3).toISOString().slice(0, 10) : null });
      }
      const place = b.link === 'place', text = String(b.text || '').trim(), to = place ? 'https://newkick-place.pages.dev/' : 'https://com.timeinout.kr/OvertimeMng/List';
      if (!text || text.length > 200) return bad('문구는 1~200자로 보내 주세요');
      await kakaoSend(await kakaoToken(env), { object_type: 'text', text, link: { web_url: to, mobile_web_url: to }, button_title: place ? '플레이스 열기' : '결재 화면 열기' });
      return j({ ok: true });
    }

    // 업체 화면: 로그인 없이 주소(/c/업체주소)로 열람
    if (p === 'data' && m === 'GET') {
      const d = await clientData(env, url.searchParams.get('c') || '', 400);   // 마감 회차 히스토리까지
      return d ? j(d) : bad('없는 업체예요', 404);
    }
    if (p.startsWith('cap/') && m === 'GET') {
      const key = decodeURIComponent(p.slice(4));
      const o = await env.CAPS.getWithMetadata(key, 'arrayBuffer');
      if (!o || !o.value) return new Response('not found', { status: 404 });
      return new Response(o.value, { headers: { 'content-type': o.metadata?.ct || 'image/jpeg', 'cache-control': 'public, max-age=86400' } });
    }

    const me = await readSession(req, env);
    if (!me) return bad('로그인이 필요합니다', 401);
    if (p === 'me') return j({ login: me.login, name: me.name, role: me.role });

    if (p === 'password' && m === 'POST') {               // 내 비밀번호 변경 (관리자·편집자)
      const b = await req.json().catch(() => ({}));
      const u = await env.DB.prepare('SELECT pw FROM users WHERE id=?').bind(me.id).first();
      if (!u || !(await checkPw(String(b.current || ''), u.pw))) return bad('현재 비밀번호가 맞지 않아요');
      if (String(b.next || '').length < 8) return bad('새 비밀번호는 8자 이상이어야 해요');
      await env.DB.prepare('UPDATE users SET pw=? WHERE id=?').bind(await makePw(String(b.next)), me.id).run();
      await logEv(env, req, me.login, 'password', null);
      return j({ ok: true });
    }

    // ---------- 계정 관리 (관리자만) ----------
    const um = p.match(/^admin\/users(?:\/(\d+))?$/);
    if (um) {
      if (me.role !== 'admin') return bad('관리자만 쓸 수 있는 메뉴예요', 403);
      const DB = env.DB, uid = um[1] ? +um[1] : null;
      const activeAdmins = async () => (await DB.prepare("SELECT COUNT(*) n FROM users WHERE role='admin' AND active=1").first()).n;
      if (m === 'GET' && !uid) {
        const { results } = await DB.prepare('SELECT id, login, name, role, active, last_login, created_at FROM users ORDER BY active DESC, role, login').all();
        return j(results);
      }
      if (m === 'POST' && !uid) {
        const b = await req.json().catch(() => ({}));
        const login = String(b.login || '').trim(), password = String(b.password || '');
        if (!/^[A-Za-z0-9._-]{2,30}$/.test(login)) return bad('아이디는 영문·숫자· . _ - 로 2~30자 입력해 주세요');
        if (password.length < 8) return bad('비밀번호는 8자 이상이어야 해요');
        if (await DB.prepare('SELECT 1 FROM users WHERE login=?').bind(login).first()) return bad('이미 있는 아이디예요');
        const role = b.role === 'admin' ? 'admin' : 'editor';
        const r = await DB.prepare('INSERT INTO users (login, name, role, pw) VALUES (?,?,?,?) RETURNING id')
          .bind(login, String(b.name || '').trim().slice(0, 40), role, await makePw(password)).first();
        await logEv(env, req, me.login, 'user_add', `${login} (${role})`);
        return j({ ok: true, id: r.id });
      }
      if (m === 'PATCH' && uid) {
        const b = await req.json().catch(() => ({}));
        const u = await DB.prepare('SELECT * FROM users WHERE id=?').bind(uid).first();
        if (!u) return bad('없는 계정이에요', 404);
        const ch = [];
        if (b.role !== undefined) {
          const role = b.role === 'admin' ? 'admin' : 'editor';
          if (role !== u.role) {
            if (uid === me.id) return bad('본인 계정의 권한은 바꿀 수 없어요');
            if (u.role === 'admin' && u.active && (await activeAdmins()) <= 1) return bad('관리자가 한 명은 남아 있어야 해요');
            await DB.prepare('UPDATE users SET role=? WHERE id=?').bind(role, uid).run(); ch.push('권한 ' + role);
          }
        }
        if (b.name !== undefined) { await DB.prepare('UPDATE users SET name=? WHERE id=?').bind(String(b.name).trim().slice(0, 40), uid).run(); ch.push('이름'); }
        if (b.password !== undefined) {
          if (String(b.password).length < 8) return bad('비밀번호는 8자 이상이어야 해요');
          await DB.prepare('UPDATE users SET pw=? WHERE id=?').bind(await makePw(String(b.password)), uid).run(); ch.push('비밀번호');
        }
        if (b.active !== undefined) {
          const on = b.active ? 1 : 0;
          if (!on && uid === me.id) return bad('본인 계정은 중지할 수 없어요');
          if (!on && u.role === 'admin' && u.active && (await activeAdmins()) <= 1) return bad('관리자가 한 명은 남아 있어야 해요');
          await DB.prepare('UPDATE users SET active=? WHERE id=?').bind(on, uid).run(); ch.push(on ? '다시 사용' : '중지');
        }
        await logEv(env, req, me.login, 'user_edit', `${u.login} ${ch.join(', ')}`);
        return j({ ok: true });
      }
      return bad('없는 경로', 404);
    }

    if (p === 'admin/data' && m === 'GET') return j(await adminData(env, Math.min(+url.searchParams.get('days') || 62, 400)));

    if (p === 'admin/items' && m === 'POST') {           // 신규 등록 (업체 없으면 같이 만듦)
      const b = await req.json();
      const name = String(b.company_name || '').trim(), keyword = String(b.keyword || '').trim();
      if (!name || !keyword) return bad('업체명과 키워드를 입력해 주세요');
      const pid = await resolvePlace(b.link);
      if (!pid) return bad('플레이스 링크에서 업체 ID를 찾지 못했어요. 링크를 다시 확인해 주세요');
      let co = await env.DB.prepare('SELECT slug FROM companies WHERE name=?').bind(name).first();
      if (!co) {
        const slug = String(b.slug || '').trim().toLowerCase();
        if (!/^[a-z0-9-]{2,30}$/.test(slug)) return bad('업체 주소는 영문 소문자·숫자·- 로 2~30자 입력해 주세요');
        if (await env.DB.prepare('SELECT 1 FROM companies WHERE slug=?').bind(slug).first()) return bad('이미 쓰고 있는 업체 주소예요');
        await env.DB.prepare('INSERT INTO companies (slug, name) VALUES (?,?)').bind(slug, name).run();
        co = { slug };
      }
      const dup = await env.DB.prepare('SELECT id FROM items WHERE company=? AND keyword=? AND place_id=? AND active=1').bind(co.slug, keyword, pid).first();
      if (dup) return bad('이미 추적 중인 키워드예요');
      const start = /^\d{4}-\d{2}-\d{2}$/.test(b.start || '') ? b.start : kst();
      const r = await env.DB.prepare('INSERT INTO items (company, keyword, place_id, place_name, place_url, top_n, target, cycle_from) VALUES (?,?,?,?,?,?,?,?) RETURNING id')
        .bind(co.slug, keyword, pid, String(b.place_name || '').trim(), String(b.link || '').trim(), Math.min(Math.max(+b.top_n || 5, 1), 10),
          Math.min(Math.max(+b.target || 25, 1), 365), start).first();
      await logEv(env, req, me.login, 'item_add', `${name} / ${keyword} / ${pid}`);
      let run = null;
      if (b.check_now) run = await dispatch(env, { slot: 'manual', ids: String(r.id), force: 'true' });
      return j({ ok: true, id: r.id, place_id: pid, slug: co.slug, run });
    }
    const im = p.match(/^admin\/items\/(\d+)$/);
    if (im && m === 'PATCH') {
      const b = await req.json(), id = +im[1];
      if (b.keyword !== undefined) await env.DB.prepare('UPDATE items SET keyword=? WHERE id=?').bind(String(b.keyword).trim(), id).run();
      if (b.memo !== undefined) await env.DB.prepare('UPDATE items SET memo=? WHERE id=?').bind(String(b.memo).slice(0, 500), id).run();
      if (b.target !== undefined) await env.DB.prepare('UPDATE items SET target=? WHERE id=?').bind(Math.min(Math.max(+b.target || 25, 1), 365), id).run();
      if (b.start !== undefined && /^\d{4}-\d{2}-\d{2}$/.test(b.start)) await env.DB.prepare('UPDATE items SET cycle_from=? WHERE id=?').bind(b.start, id).run();
      if (b.active === 0 || b.active === false) await env.DB.prepare("UPDATE items SET active=0, closed_at=?, close_kind='manual' WHERE id=?").bind(kst(), id).run();
      if (b.active === 1 || b.active === true) await env.DB.prepare('UPDATE items SET active=1, closed_at=NULL, close_kind=NULL WHERE id=?').bind(id).run();
      if (b.extend) {   // 연장 = 새 회차를 별도 항목으로 만들고 지난 회차는 마감 기록으로 그대로 보관 (히스토리 유지)
        const o = await env.DB.prepare('SELECT * FROM items WHERE id=?').bind(id).first();
        if (!o) return bad('없는 항목이에요', 404);
        if (o.active) await env.DB.prepare("UPDATE items SET active=0, closed_at=?, close_kind=COALESCE(close_kind,'manual') WHERE id=?").bind(kst(), id).run();
        // 오늘 노출이 지난 회차에 이미 집계됐으면 새 회차는 내일부터 (하루가 두 회차에 겹쳐 집계되지 않게)
        const used = await env.DB.prepare('SELECT 1 FROM checks WHERE item_id=? AND date=? AND in_top=1').bind(id, kst()).first();
        const from = used ? kst(1) : kst();
        const nr = await env.DB.prepare('INSERT INTO items (company, keyword, place_id, place_name, place_url, top_n, target, cycle_from, round, memo) VALUES (?,?,?,?,?,?,?,?,?,?) RETURNING id')
          .bind(o.company, o.keyword, o.place_id, o.place_name, o.place_url, o.top_n, Math.min(Math.max(+b.target || o.target || 25, 1), 365), from, (o.round || 1) + 1, o.memo || '').first();
        await logEv(env, req, me.login, 'item_extend', o.keyword + ' ' + ((o.round || 1) + 1) + '회차');
        return j({ ok: true, id: nr.id, round: (o.round || 1) + 1, start: from });
      }
      if (b.link) {
        const pid = await resolvePlace(b.link);
        if (!pid) return bad('플레이스 링크에서 업체 ID를 찾지 못했어요');
        await env.DB.prepare("UPDATE items SET place_id=?, place_url=?, place_name='' WHERE id=?").bind(pid, String(b.link).trim(), id).run();
      }
      await logEv(env, req, me.login, 'item_edit', id + ' ' + JSON.stringify(b).slice(0, 200));
      return j({ ok: true });
    }
    if (im && m === 'DELETE') {
      const id = +im[1];
      const { results } = await env.DB.prepare('SELECT cap_key FROM checks WHERE item_id=? AND cap_key IS NOT NULL').bind(id).all();
      for (const c of results) await env.CAPS.delete(c.cap_key).catch(() => {});
      await env.DB.batch([env.DB.prepare('DELETE FROM checks WHERE item_id=?').bind(id), env.DB.prepare('DELETE FROM items WHERE id=?').bind(id)]);
      await logEv(env, req, me.login, 'item_delete', id);
      return j({ ok: true });
    }
    if (p === 'admin/run' && m === 'POST') {              // 지금 체크
      const b = await req.json().catch(() => ({}));
      const ids = (b.ids || []).map(Number).filter(Boolean).join(',');
      const d = await dispatch(env, { slot: 'manual', ids, force: b.force === false ? 'false' : 'true' });
      await env.DB.prepare('INSERT INTO runs (date, slot, status, detail, at) VALUES (?,?,?,?,?)').bind(kst(), 'manual:' + me.login, d.ok ? 'started' : 'failed', d.ok ? (ids ? '항목 ' + ids : '전체') : d.reason, nowKst()).run();
      return d.ok ? j({ ok: true }) : bad(d.reason, 500);
    }
    if (p === 'admin/kakao') {                            // 카카오톡 연결 (관리자만, 키 값은 돌려주지 않음)
      if (me.role !== 'admin') return bad('관리자만 쓸 수 있는 메뉴예요', 403);
      if (m === 'POST') {
        const b = await req.json().catch(() => ({}));
        if (!b.rest_api_key || !b.client_secret || !b.refresh_token) return bad('연결 정보가 부족해요');
        await kakaoRefresh(env, { rest_api_key: String(b.rest_api_key), client_secret: String(b.client_secret), refresh_token: String(b.refresh_token), refresh_expires_at: +b.refresh_expires_at || 0 });
        await logEv(env, req, me.login, 'kakao_connect', null);
      }
      const s = await vaultGet(env, 'kakao');
      return j({ connected: !!s, expires: s && s.refresh_expires_at ? new Date(s.refresh_expires_at + 9 * 3600e3).toISOString().slice(0, 10) : null });
    }
    if (p === 'admin/kakao/send' && m === 'POST') {       // 다른 관리 화면의 보고 문구를 내 카톡(나와의 채팅)으로 보내기 (관리자만, 한 번에 한 건). check=1 이면 발송 없이 연결만 점검
      if (me.role !== 'admin') return bad('관리자만 쓸 수 있는 메뉴예요', 403);
      const b = await req.json().catch(() => ({}));
      if (b.check) {
        const r = await fetch('https://kapi.kakao.com/v1/user/access_token_info', { headers: { Authorization: 'Bearer ' + await kakaoToken(env) } });
        return j({ ok: r.status === 200, status: r.status });
      }
      const text = String(b.text || '').trim(), to = String(b.url || '');
      const bt = (Array.isArray(b.buttons) ? b.buttons : []).slice(0, 2).map(x => ({ title: String(x.title || '').slice(0, 14), url: String(x.url || '') }));     // 버튼은 최대 2개 (없으면 '보고서 보기' 하나)
      if (!text || text.length > 200) return bad('문구는 1~200자여야 해요');
      if (![to, ...bt.map(x => x.url)].every(u => /^https:\/\/newkick(-[a-z]+)?\.pages\.dev\//.test(u)) || bt.some(x => !x.title)) return bad('주소를 확인해 주세요');
      await kakaoSend(await kakaoToken(env), { object_type: 'text', text, link: { web_url: to, mobile_web_url: to }, ...(bt.length ? { buttons: bt.map(x => ({ title: x.title, link: { web_url: x.url, mobile_web_url: x.url } })) } : { button_title: '보고서 보기' }) });
      await logEv(env, req, me.login, 'kakao_send', text.slice(0, 60));
      return j({ ok: true });
    }
    if (p === 'admin/report') {                           // GET = 문구 미리보기 / POST = 내 카톡으로 시험 발송 (발송 기록에는 남기지 않음)
      const b = m === 'POST' ? await req.json().catch(() => ({})) : Object.fromEntries(url.searchParams);
      if (!b.item) return j({ due: (await dueReports(env)).map(x => ({ item: x.it.id, date: x.date })), plan: await reportPlan(env), holidays: [...await holidays(env)].filter(d => d > kst()).sort() });
      const it = await env.DB.prepare(`SELECT ${REPORT_COLS} FROM items i JOIN companies c ON c.slug=i.company WHERE i.id=?`).bind(+b.item).first();
      if (!it || !/^\d{4}-\d{2}-\d{2}$/.test(b.date || '')) return bad('항목과 날짜를 확인해 주세요');
      const msg = await buildReport(env, url.origin, it, b.date);
      if (m === 'POST') {
        if (me.role !== 'admin') return bad('관리자만 쓸 수 있는 메뉴예요', 403);
        await sendReport(env, msg, '[시험 발송] ');
      }
      return j(msg);
    }
    if (p === 'admin/companies' && m === 'PATCH') {
      const b = await req.json();
      if (b.memo !== undefined) await env.DB.prepare('UPDATE companies SET memo=? WHERE slug=?').bind(String(b.memo).slice(0, 500), b.slug).run();
      if (b.active !== undefined) await env.DB.prepare('UPDATE companies SET active=? WHERE slug=?').bind(b.active ? 1 : 0, b.slug).run();
      return j({ ok: true });
    }
    return bad('없는 경로', 404);
  } catch (e) {
    return bad('서버 오류: ' + (e && e.message || e), 500);
  }
}

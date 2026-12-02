// ============================================================
// 持仓雷达 · 本站账号后端（Cloudflare Worker + KV，免费版可用）
// 部署：dash.cloudflare.com → Workers & Pages → 新建 Worker →
//      把本文件内容粘贴进去 → 先建一个 KV 命名空间（名字任意，
//      如 radar-auth），在 Worker 设置 → 变量里绑定 KV，变量名
//      必须是 AUTH_KV → 部署。部署后地址形如：
//      https://radar-auth.<你的workers子域>.workers.dev
//      再把 radar.html 顶部 AUTH_API 改成这个地址。
// 安全：密码用 PBKDF2（10 万次迭代 + 随机盐）存哈希，不存明文；
//      会话 token 32 字节随机，KV 里 30 天过期；注册/登录按 IP
//      限流。轻量系统，请勿与重要账号共用密码。
// ============================================================

const ALLOWED_ORIGIN = 'https://xiaoxiaoke.ccwu.cc';
const SESSION_DAYS = 30;
const PBKDF2_ITERS = 100000;

function corsHeaders(req) {
  const origin = req.headers.get('Origin');
  return {
    'Access-Control-Allow-Origin': origin === ALLOWED_ORIGIN ? origin : ALLOWED_ORIGIN,
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization',
    'Access-Control-Max-Age': '86400',
    'Content-Type': 'application/json; charset=utf-8',
  };
}
const json = (req, obj, status = 200) =>
  new Response(JSON.stringify(obj), { status, headers: corsHeaders(req) });

function b64encode(bytes) {
  let s = '';
  bytes.forEach(b => (s += String.fromCharCode(b)));
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function b64decode(str) {
  str = str.replace(/-/g, '+').replace(/_/g, '/');
  while (str.length % 4) str += '=';
  const bin = atob(str);
  return Uint8Array.from(bin, c => c.charCodeAt(0));
}
function randBytes(n) {
  const a = new Uint8Array(n);
  crypto.getRandomValues(a);
  return a;
}
function hex(bytes) {
  return [...bytes].map(b => b.toString(16).padStart(2, '0')).join('');
}
async function hashPassword(password, salt) {
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt, iterations: PBKDF2_ITERS, hash: 'SHA-256' },
    key, 256
  );
  return new Uint8Array(bits);
}
function constTimeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}
function validUsername(u) { return /^[\u4e00-\u9fa5A-Za-z0-9_]{2,20}$/.test(u); }
function validEmail(e) { return /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(e); }

async function rateLimit(env, ip, action, max) {
  const key = `rl:${ip}:${action}`;
  const cur = parseInt((await env.AUTH_KV.get(key)) || '0', 10);
  if (cur >= max) return false;
  await env.AUTH_KV.put(key, String(cur + 1), { expirationTtl: 3600 });
  return true;
}
function clientIp(req) {
  return req.headers.get('CF-Connecting-IP') || req.headers.get('X-Forwarded-For') || 'unknown';
}

async function handleRegister(req, env) {
  const body = await req.json().catch(() => null);
  if (!body) return json(req, { ok: false, error: '请求格式不对。' });
  const username = String(body.username || '').trim();
  const email = String(body.email || '').trim().toLowerCase();
  const password = String(body.password || '');
  if (!validUsername(username)) return json(req, { ok: false, error: '用户名 2–20 个字符，可用字母、数字、下划线或中文。' });
  if (!validEmail(email)) return json(req, { ok: false, error: '邮箱格式不对。' });
  if (password.length < 8 || password.length > 128) return json(req, { ok: false, error: '密码至少 8 位。' });
  if (!(await rateLimit(env, clientIp(req), 'register', 10))) {
    return json(req, { ok: false, error: '注册太频繁，请 1 小时后再试。' }, 429);
  }
  const ukey = `user:${username.toLowerCase()}`;
  const ekey = `email:${email}`;
  if (await env.AUTH_KV.get(ukey)) return json(req, { ok: false, error: '这个用户名已被注册。' });
  if (await env.AUTH_KV.get(ekey)) return json(req, { ok: false, error: '这个邮箱已被注册。' });
  const salt = randBytes(16);
  const hash = await hashPassword(password, salt);
  await env.AUTH_KV.put(ukey, JSON.stringify({
    username, email,
    salt: b64encode(salt), hash: b64encode(hash),
    iters: PBKDF2_ITERS, createdAt: new Date().toISOString(),
  }));
  await env.AUTH_KV.put(ekey, username.toLowerCase());
  const token = hex(randBytes(32));
  await env.AUTH_KV.put(`sess:${token}`, JSON.stringify({ username }), { expirationTtl: SESSION_DAYS * 86400 });
  return json(req, { ok: true, token, username });
}

async function handleLogin(req, env) {
  const body = await req.json().catch(() => null);
  if (!body) return json(req, { ok: false, error: '请求格式不对。' });
  const account = String(body.account || '').trim().toLowerCase();
  const password = String(body.password || '');
  if (!account || !password) return json(req, { ok: false, error: '请输入账号和密码。' });
  if (!(await rateLimit(env, clientIp(req), 'login', 20))) {
    return json(req, { ok: false, error: '登录太频繁，请 1 小时后再试。' }, 429);
  }
  let ukey = `user:${account}`;
  let raw = await env.AUTH_KV.get(ukey);
  if (!raw && account.includes('@')) {
    const uname = await env.AUTH_KV.get(`email:${account}`);
    if (uname) { ukey = `user:${uname}`; raw = await env.AUTH_KV.get(ukey); }
  }
  // 账号或密码不对时返回同一句话，不透露是哪一个错了
  if (!raw) return json(req, { ok: false, error: '账号或密码不对。' });
  const user = JSON.parse(raw);
  const hash = await hashPassword(password, b64decode(user.salt));
  if (!constTimeEqual(hash, b64decode(user.hash))) {
    return json(req, { ok: false, error: '账号或密码不对。' });
  }
  const token = hex(randBytes(32));
  await env.AUTH_KV.put(`sess:${token}`, JSON.stringify({ username: user.username }), { expirationTtl: SESSION_DAYS * 86400 });
  return json(req, { ok: true, token, username: user.username });
}

async function handleMe(req, env) {
  const auth = req.headers.get('Authorization') || '';
  const token = auth.replace(/^Bearer\s+/i, '');
  if (!token) return json(req, { ok: false, error: '未登录。' }, 401);
  const sess = await env.AUTH_KV.get(`sess:${token}`);
  if (!sess) return json(req, { ok: false, error: '登录已过期，请重新登录。' }, 401);
  return json(req, { ok: true, username: JSON.parse(sess).username });
}

async function handleLogout(req, env) {
  const auth = req.headers.get('Authorization') || '';
  const token = auth.replace(/^Bearer\s+/i, '');
  if (token) await env.AUTH_KV.delete(`sess:${token}`);
  return json(req, { ok: true });
}

// ---- 直连上游：GET /api/radar ----
// 页面每 60 秒调它拿最新持仓，不再依赖 GitHub Actions 定时快照
// （定时任务从未自动跑过）。上游是公开接口，服务端直抓不怕 CORS。
// 同一个 Worker 实例内缓存 30 秒，避免多人同时刷新时反复抓上游。
const UPSTREAM = 'https://coin.911quant.com/api/public/traders/2';
const RADAR_CACHE_SECONDS = 30;
let radarCache = { at: 0, data: null };
// ---- 30 天表现数据（币安官方接口直取，无需 key）----
// 911quant 只有持仓/权益，没有收益率、盈亏、跟单者盈亏这些官方口径
// 数字，所以表现数据单独走币安自己的公开接口：
// GET /bapi/futures/v1/public/future/copy-trade/lead-portfolio/performance
// 注意：Kopyon 走不通——它匿名限流每天每 IP 只有 10 次（Worker 共享
// 出口 IP 额度一下就耗尽），而且不回 Access-Control-Allow-Origin，
// 浏览器直调会被 CORS 拦；币安官方接口没这些问题。
// 币安返回的是百分比数字（roi 169.8 即 +169.80%），这里统一换算成
// 小数再交给页面。10 分钟缓存，失败时用上一次的数据兜底。
const BINANCE_PERF = 'https://www.binance.com/bapi/futures/v1/public/future/copy-trade/lead-portfolio/performance?portfolioId=5075281354358777856&timeRange=30D';
const STATS_CACHE_SECONDS = 600;
let statsCache = { at: 0, data: null };
async function fetchStats() {
  const now = Date.now();
  if (statsCache.data && now - statsCache.at < STATS_CACHE_SECONDS * 1000) return statsCache.data;
  try {
    const r = await fetch(BINANCE_PERF, {
      headers: { 'User-Agent': 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36' },
      signal: AbortSignal.timeout(10000),
    });
    if (!r.ok) return statsCache.data;
    const d = (await r.json()).data;
    if (!d || d.roi === undefined || d.pnl === undefined) return statsCache.data;
    const stats = {
      roi: d.roi / 100, pnl: d.pnl, maxDrawdown: d.mdd / 100,
      copierPnl: d.copierPnl, winRate: d.winRate / 100, wins: d.winOrders,
      trades: d.totalOrder, sharpeRatio: parseFloat(d.sharpRatio),
      statsFetchedAt: new Date(now + 8 * 3600 * 1000).toISOString().replace('Z', '+08:00'),
    };
    statsCache = { at: now, data: stats };
    return stats;
  } catch (e) {
    return statsCache.data;
  }
}
async function handleRadar(req) {
  const now = Date.now();
  if (radarCache.data && now - radarCache.at < RADAR_CACHE_SECONDS * 1000) {
    return json(req, radarCache.data);
  }
  try {
    const r = await fetch(UPSTREAM, {
      headers: { 'User-Agent': 'kerong-radar/1.0' },
      signal: AbortSignal.timeout(10000),
    });
    if (!r.ok) throw new Error('upstream HTTP ' + r.status);
    const d = await r.json();
    if (d.id !== 2 || d.name !== '熬鹰资本') throw new Error('upstream data mismatch');
    d.fetchedAt = new Date(now + 8 * 3600 * 1000).toISOString().replace('Z', '+08:00');
    d.source = UPSTREAM;
    d.live = true;
    const stats = await fetchStats();
    if (stats) d.stats = stats;
    radarCache = { at: now, data: d };
    return json(req, d);
  } catch (e) {
    return json(req, { ok: false, error: '上游暂不可用，请稍后再试。' }, 502);
  }
}

// ============================================================
// 实盘跟单（API 自动执行）
// ------------------------------------------------------------
// 路线：币安官方跟单名额已满（1000/1000），改走用户自己的币安
// API 密钥自动镜像。执行器挂在本 Worker 的 cron 上（需在
// Cloudflare 面板给本 Worker 加 Cron Trigger：*/1 * * * *）：
// 每分钟拉带单员持仓（911quant 上游）→ 拉用户币安合约账户持仓
// → 按「跟单资金上限 ÷ 带单员权益」的比例算目标仓位 → 市价单
// 把账户仓位对齐到目标（对账式镜像，漏掉的开仓事件会被下一轮
// 自动补齐，不靠逐条事件追赶）。
// 安全设计：
// - 密钥经子页面表单 HTTPS 直传本 Worker、存 KV，永不回传、
//   不进页面与日志；状态接口只回密钥后 4 位。
// - 默认演练模式（dryRun=true）：只算单、记日志，绝不下单；
//   用户在子页面明确切换后才实盘。
// - 护栏：单轮最多 10 单、小额调整（<5 USDT 名义）不追、
//   保证金不足时按比例缩小、数据源拉不到就整轮跳过
//   （绝不用旧数据下单）、一键平仓并停止、随时解绑。
// - 已知边界（子页面已向用户明示）：上游检出延迟 2–3 分钟、
//   市价单滑点、Cloudflare 出口 IP 不固定导致密钥无法设 IP 白
//   名单（务必只开合约交易权限、关闭提现）。
// ============================================================
const COPY_HOSTS = ['https://fapi.binance.com', 'https://www.binance.com/fapi'];
const OKX_HOSTS = ['https://www.okx.com.', 'https://app.okx.com', 'https://www.okx.com']; // www.okx.com 从 Worker 出口被 CF 拦 1016；带尾点的主机名 www.okx.com. 与 www 同一密钥库、可能绕开拦截，放第一；app.okx.com 是另一套集群（部分账户的 Key 在那边查不到、回 50119），只作备选；aws.okx.com 实测连不通
const COPY_MAX_ORDERS_PER_RUN = 10;
const COPY_MIN_ADJUST_NOTIONAL = 3; // 小于这个名义额的仓位偏差不追（省手续费、防抖动），全平除外；2026-11-19 由 15 降到 5、2026-11-21 再降到 3（用户拍板）
// 跳过名单：这些品种在欧易没有对应的 USDT 永续合约，执行器跟不了，每分钟重试只会刷“下单失败”日志、
// 还逼每轮写一次状态白烧 KV 额度。2026-12-02 用户拍板跳过 ANT（欧易无 ANT USDT 永续，
// 执行器 17:23–17:39 已连失败 15 次）。以后欧易上了该合约，再从名单里去掉即可恢复跟单。
const COPY_SKIP_SYMBOLS = new Set(['ANTUSDT']);
// 仓位比例规则（2026-11-19 用户拍板，取代固定锚定为主算法）：默认按双方权益比例——
// 我方每笔仓位名义金额 = 带单员该笔名义金额 ×（我方权益 ÷ 带单员权益），
// 两边仓位占各自权益的百分比始终一致（例：他权益 38 万、开 10 万＝26.3%，我方也开我方权益的 26.3%）。
// 权益每轮现读、比例自动跟着变（复利）；带单员权益数据异常时回落到下面的锚定比例兜底。
// 锚定规则（2026-11-18 23:56 拍板，现为备用）：名义金额 × ANCHOR_RATIO，默认 50/380,000
// （他开 38 万 → 我方 50 U；76 万 → 100 U；19 万 → 25 U）。杠杆继续跟随他的，
// 保证金护栏只在钱实在不够时最后兜底等比缩小，不再决定仓位大小。
const ANCHOR_LEADER_DEFAULT = 380000;
const ANCHOR_MINE_DEFAULT = 50;
const ANCHOR_RATIO_DEFAULT = ANCHOR_MINE_DEFAULT / ANCHOR_LEADER_DEFAULT;

async function hmacHex(secret, msg) {
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const sig = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(msg));
  return hex(new Uint8Array(sig));
}
async function bnFetch(keys, host, method, path, params, signed) {
  const qs = new URLSearchParams(params || {});
  if (signed) {
    qs.set('timestamp', String(Date.now()));
    qs.set('recvWindow', '10000');
    qs.set('signature', await hmacHex(keys.secret, qs.toString()));
  }
  const r = await fetch(host + path + '?' + qs.toString(), {
    method,
    headers: { 'X-MBX-APIKEY': keys.key, 'User-Agent': 'kerong-radar-copy/1.0' },
    signal: AbortSignal.timeout(12000),
  });
  const text = await r.text();
  let data;
  try { data = JSON.parse(text); } catch (e) { data = { raw: text }; }
  if (!r.ok) {
    const err = new Error((data && data.msg) || ('币安接口 HTTP ' + r.status));
    err.code = data && data.code;
    err.status = r.status;
    throw err;
  }
  return data;
}
async function bnTryHosts(keys, method, path, params, signed) {
  // 先用存下来的可用 host；失败（网络/451/403）自动换另一个并回写
  const order = keys.host ? [keys.host, ...COPY_HOSTS.filter(h => h !== keys.host)] : COPY_HOSTS;
  let lastErr = null;
  for (const host of order) {
    try {
      const data = await bnFetch(keys, host, method, path, params, signed);
      keys.host = host;
      return data;
    } catch (e) {
      lastErr = e;
      if (e.code === -1022 || e.code === -2015) throw e; // 密钥本身的问题，换 host 没用
    }
  }
  throw lastErr || new Error('币安接口不可达');
}

function hexToB64(hexStr) {
  const bytes = new Uint8Array(hexStr.match(/.{2}/g).map(b => parseInt(b, 16)));
  let bin = '';
  bytes.forEach(b => { bin += String.fromCharCode(b); });
  return btoa(bin);
}
// 欧易 API v5 签名请求：签名 = Base64(HMAC-SHA256(secret, 时间戳+方法+路径+请求体))
async function okxFetch(keys, host, method, path, bodyObj) {
  const ts = new Date().toISOString();
  const body = bodyObj ? JSON.stringify(bodyObj) : '';
  const sign = hexToB64(await hmacHex(keys.secret, ts + method.toUpperCase() + path + body));
  const r = await fetch(host + path, {
    method,
    headers: {
      'OK-ACCESS-KEY': keys.key,
      'OK-ACCESS-SIGN': sign,
      'OK-ACCESS-TIMESTAMP': ts,
      'OK-ACCESS-PASSPHRASE': keys.passphrase || '',
      'Content-Type': 'application/json',
      'User-Agent': 'kerong-radar-copy/1.0',
    },
    body: body || undefined,
    signal: AbortSignal.timeout(8000),
  });
  const text = await r.text();
  let data;
  try { data = JSON.parse(text); } catch (e) { data = { code: String(r.status), msg: text }; }
  if (!r.ok || (data.code !== undefined && data.code !== '0')) {
    const err = new Error((data && data.msg) || ('欧易接口 HTTP ' + r.status));
    err.code = data && data.code;
    err.status = r.status;
    throw err;
  }
  return data;
}
async function okxTryHosts(keys, method, path, bodyObj) {
  // 尾点域名与 www 同一密钥库、且从 Worker 出口可达，固定排第一；存档 host 可能已被写成慢/坏域名，别让它拖死整轮（cron 轮次超时会被静默杀掉）
  const order = ['https://www.okx.com.'];
  if (keys.host && !order.includes(keys.host)) order.push(keys.host);
  for (const h of OKX_HOSTS) if (!order.includes(h)) order.push(h);
  let lastErr = null;
  for (const host of order) {
    try {
      const data = await okxFetch(keys, host, method, path, bodyObj);
      keys.host = host;
      return data;
    } catch (e) {
      lastErr = e;
      // 欧易返回了 5 位数业务错误码 = 请求已到达欧易 API、答复是权威的，换 host 只会把真错误盖掉
      if (/^5\d{4}$/.test(String(e.code)) && String(e.code) !== '50119') throw e; // 例外：50119 = 这个集群没有这把 Key（各集群密钥库不同步），不算权威答复，继续换下一个 host
    }
  }
  throw lastErr || new Error('欧易接口不可达');
}

/* COPYPURE:START —— 纯计算部分（无 IO，本地可单测） */
function copyRoundStep(qty, step) {
  if (!step || step <= 0) return qty;
  return parseFloat((Math.floor(qty / step) * step).toFixed(8));
}
/* 就近取整到步进（用户 2026-11-22 拍板）：开单按目标 USDT 金额下单的口径——
   数量换算到最接近的一格步进，误差最多半格；向下取整会系统性少开一格
   （实测 BTC 目标 0.000395 被砍成 0.0003，名义 23.3 U 只开到 17.7 U）。
   只用于开/加/减仓的差额；全平、止盈止损、手动平仓仍用向下取整，绝不超平。 */
function copyRoundStepNearest(qty, step) {
  if (!step || step <= 0) return qty;
  return parseFloat((Math.round(qty / step) * step).toFixed(8));
}
function copyLeverageFor(settings, leaderEffLev) {
  if (settings.leverageMode === 'follow') {
    const v = Math.round(leaderEffLev || 5);
    return Math.min(20, Math.max(1, v));
  }
  return Math.min(20, Math.max(1, parseInt(settings.fixedLeverage, 10) || 5));
}
function copyAnchorRatio(settings) {
  const r = settings && parseFloat(settings.anchorRatio);
  if (isFinite(r) && r > 0) return r;
  // 旧设置没有 anchorRatio 时按用户拍板的 50/380,000 走，不回落到已废弃的资金上限算法
  const leader = settings && parseFloat(settings.anchorLeader);
  const mine = settings && parseFloat(settings.anchorMine);
  if (isFinite(leader) && leader > 0 && isFinite(mine) && mine > 0) return mine / leader;
  return 50 / 380000; // 与 ANCHOR_RATIO_DEFAULT 同值；此处写死字面量，让纯计算块保持可独立单测
}
function copySizingRatio(settings, ourEquity, leader) {
  // 本轮仓位比例：默认权益比例（我方权益 ÷ 带单员权益）。带单员权益不可信时回落锚定比例，绝不用异常比例下单：
  // 权益缺失/非正、数据源标 equityStale、或他权益不到我方 20 倍（疑似他把资金提出组合后的残值——
  // 2026-11-19 实测他空仓时 equity 只剩 500.29，而带仓时约 38 万；残值算出的比例会放大十几倍）。
  const le = leader ? parseFloat(leader.equity) : NaN;
  const oe = parseFloat(ourEquity);
  if (isFinite(le) && le > 0 && isFinite(oe) && oe > 0 && leader.equityStale !== true && le >= oe * 20) {
    return { ratio: oe / le, source: 'equity' };
  }
  return { ratio: copyAnchorRatio(settings), source: 'anchor' };
}
function copyDesiredPositions(leaderPositions, anchorRatio) {
  // 目标仓位（带符号：多 + / 空 −）：先算带单员该笔仓位的名义金额（数量 × 标记价），
  // 按锚定比例换算成我方名义金额，再除以标记价换回数量。标记价缺失时退化为按数量同比例。
  const out = {};
  if (!anchorRatio || anchorRatio <= 0) return out;
  for (const p of leaderPositions || []) {
    const mark = p.markPrice || 0;
    const qty = mark > 0 ? (p.quantity * mark * anchorRatio) / mark : p.quantity * anchorRatio;
    const signed = (p.side === 'LONG' ? 1 : -1) * qty;
    out[p.symbol + '_' + p.side] = { symbol: p.symbol, side: p.side, qty: signed, markPrice: p.markPrice, ratio: anchorRatio };
  }
  return out;
}
/* 事件驱动对齐（用户 2026-11-21 22:29 拍板）：只在他仓位真的变了（开/加/减/平）时才动单；
   他不动仓位时，哪怕双方权益比例漂移也不补开——补开的成交价和他开仓价差太多。
   prevLeader = 上轮基线 {key: 带符号数量}；数量变化 ≤0.5% 不算变化且不更新基线（小变化攒到下次一起算）。
   返回 { desired, prevLeader, pending, changedKeys, baseline }：
   - 变化的 key：desired = 全量目标（对齐到他最新总仓 × 当前比例，成交时点贴近他的成交价）
   - 没变的 key：我们持仓的 desired = 实际仓位（原地不动）；没持仓的不给目标（不开）
   - 他已平掉的 key：不给目标（对账会生成全平单）
   - pending：本轮「激活」的 key 先都标记，调用方按「还没开出且他还持有」修剪——
     用于方向反转时新方向被旧仓挡住、下一轮旧仓平完后继续开
   - baseline=true（还没有基线）：只记基线、持仓原地不动、不开新仓 */
function copyEventDesired(fullDesired, actual, curLeader, prevLeader, pending) {
  const desired = {};
  const newPrev = {};
  const newPending = {};
  const changedKeys = [];
  if (!prevLeader) {
    for (const k in curLeader) newPrev[k] = curLeader[k];
    for (const k in fullDesired) if (actual[k]) desired[k] = { ...fullDesired[k], qty: actual[k].qty };
    return { desired, prevLeader: newPrev, pending: {}, changedKeys, baseline: true };
  }
  const allKeys = new Set([...Object.keys(curLeader), ...Object.keys(prevLeader), ...Object.keys(pending || {})]);
  for (const k of allKeys) {
    const cur = curLeader[k] || 0;
    const prev = prevLeader[k] || 0;
    const eps = Math.max(Math.abs(cur), Math.abs(prev)) * 0.005;
    const changed = Math.abs(cur - prev) > eps;
    if (changed) changedKeys.push(k);
    if (cur === 0) continue; // 他已平掉：不给目标、不留基线、不挂 pending
    newPrev[k] = changed ? cur : prev; // 没变保留旧基线，小变化攒着
    if (changed || (pending && pending[k])) {
      if (fullDesired[k]) desired[k] = fullDesired[k];
      newPending[k] = true; // 调用方修剪：开出了或他平掉了就摘掉
    } else if (actual[k] && fullDesired[k]) {
      desired[k] = { ...fullDesired[k], qty: actual[k].qty }; // 没变且持仓：原地不动
    }
  }
  return { desired, prevLeader: newPrev, pending: newPending, changedKeys, baseline: false };
}
function copyComputeOrders(desired, actual, marks, filters) {
  // desired/actual: {SYM_SIDE: {symbol, side, qty(带符号), markPrice?}}
  // 返回 intents: {symbol, side, kind: OPEN|ADJUST|CLOSE|WARN, orderSide, qty, reduceOnly, notional, note}
  const intents = [];
  const keys = new Set([...Object.keys(desired || {}), ...Object.keys(actual || {})]);
  const actualBySymbol = {};
  for (const k in actual || {}) actualBySymbol[actual[k].symbol] = actual[k];
  const desiredBySymbol = {};
  for (const k in desired || {}) desiredBySymbol[desired[k].symbol] = desired[k];
  for (const key of keys) {
    const d = desired[key];
    const a = actual[key];
    const symbol = (d || a).symbol;
    const side = (d || a).side;
    // 同品种反向：账户里还持着反方向的仓（一向持仓模式下同品种只能有一边）。
    // 本轮只平旧仓，新方向等下一轮再开，避免一张市价单把平仓和开仓搅在一起。
    if (!a && d && actualBySymbol[symbol] && actualBySymbol[symbol].side !== side) continue;
    const mark = (marks && marks[symbol]) || (d && d.markPrice) || (a && a.markPrice) || 0;
    const f = (filters && filters[symbol]) || {};
    const step = f.stepSize || 0;
    const minNotional = f.minNotional || 5;
    const dQty = d ? d.qty : 0;
    const aQty = a ? a.qty : 0;
    const delta = dQty - aQty;
    if (Math.abs(delta) < 1e-12 || !mark) continue;
    if (dQty === 0) {
      // 全平：不受最小调整额限制；数量按步进取整后仍须覆盖实际仓位（取整可能略小，剩余尘仓下一轮继续）
      const q = copyRoundStep(Math.abs(aQty), step) || Math.abs(aQty);
      const flip = desiredBySymbol[symbol] && desiredBySymbol[symbol].side !== side;
      intents.push({ symbol, side, kind: 'CLOSE', orderSide: aQty > 0 ? 'SELL' : 'BUY', qty: q, reduceOnly: true, notional: q * mark, note: flip ? '方向反转，先平仓，下一轮再开新方向' : '带单员已平仓，全平跟单仓' });
      continue;
    }
    if (aQty !== 0 && Math.sign(aQty) !== Math.sign(dQty)) {
      // 方向反转：本轮先全平，下一轮再按新方向开（避免一张单里又平又开说不清）
      const q = copyRoundStep(Math.abs(aQty), step) || Math.abs(aQty);
      intents.push({ symbol, side: aQty > 0 ? 'LONG' : 'SHORT', kind: 'CLOSE', orderSide: aQty > 0 ? 'SELL' : 'BUY', qty: q, reduceOnly: true, notional: q * mark, note: '方向反转，先平仓，下一轮再开新方向' });
      continue;
    }
    const rawQty = Math.abs(delta);
    const notionalRaw = rawQty * mark;
    if (notionalRaw < Math.max(minNotional, COPY_MIN_ADJUST_NOTIONAL)) continue; // 小偏差不追
    const reducing = aQty !== 0 && Math.sign(delta) !== Math.sign(aQty);
    let q = copyRoundStepNearest(rawQty, step); // 按目标金额就近取整（见 copyRoundStepNearest 注释）
    if (reducing) q = Math.min(q, Math.abs(aQty)); // 减仓最多减到持仓量，绝不超平
    if (q <= 0 || q * mark < minNotional) continue;
    intents.push({
      symbol, side, kind: aQty === 0 ? 'OPEN' : 'ADJUST',
      orderSide: delta > 0 ? 'BUY' : 'SELL', qty: q, reduceOnly: reducing,
      notional: q * mark, note: aQty === 0 ? '新开仓' : (reducing ? '减仓对齐' : '加仓对齐'),
    });
  }
  return intents;
}
/* —— 欧易换算（纯函数） ——
   引擎内部统一用「币安数量单位」（如 BTC 个数、1000PEPE 的千枚单位）；
   欧易下单按张数：张数 = 数量 × scale ÷ ctVal，再按 lotSz 向下取整。
   scale 只用于币安 1000 前缀品种（1000PEPEUSDT ↔ 欧易 PEPE-USDT-SWAP），其余为 1。 */
function okxToContracts(qtyBase, meta) {
  if (!meta || !meta.ctVal || !meta.lotSz) return 0;
  const raw = qtyBase / meta.ctVal;
  return parseFloat((Math.floor(raw / meta.lotSz) * meta.lotSz).toFixed(8));
}
function okxPosSideFor(posMode, orderSide, reduceOnly) {
  // 单向持仓（net）模式不需要 posSide；双向模式必须带：开仓看方向，平仓看被平的那条腿
  if (posMode !== 'long_short_mode') return null;
  if (reduceOnly) return orderSide === 'SELL' ? 'long' : 'short';
  return orderSide === 'BUY' ? 'long' : 'short';
}
function okxSignedContracts(p, posMode) {
  const pos = parseFloat(p.pos);
  if (!pos) return 0;
  if (posMode === 'long_short_mode') return p.posSide === 'short' ? -Math.abs(pos) : Math.abs(pos);
  return pos; // net 模式 pos 本身带符号
}
/* 止盈止损触发判断：多头标记价涨到止盈/跌到止损触发，空头反过来。g = {tp, sl}（可为 null） */
function copyTpSlHit(side, mark, g) {
  if (!g || !mark || mark <= 0) return null;
  if (side === 'LONG') {
    if (g.tp && mark >= g.tp) return 'tp';
    if (g.sl && mark <= g.sl) return 'sl';
  } else {
    if (g.tp && mark <= g.tp) return 'tp';
    if (g.sl && mark >= g.sl) return 'sl';
  }
  return null;
}
/* COPYPURE:END */

async function copyGetJson(env, key, fallback) {
  const raw = await env.AUTH_KV.get(key);
  if (!raw) return fallback;
  try { return JSON.parse(raw); } catch (e) { return fallback; }
}
// 心跳节流：KV 免费版每天 put 上限只有 1000 次，每分钟无条件写一次心跳（1440 次）一条就超额；改成最多 10 分钟写一次
async function copyHeartbeat(env) {
  try {
    const hb = await env.AUTH_KV.get('copy:cron-hb');
    if (hb && Date.now() - Date.parse(hb) < 10 * 60 * 1000) return;
    await env.AUTH_KV.put('copy:cron-hb', new Date().toISOString());
  } catch (e) {}
}
async function requireCopyUser(req, env) {
  const auth = req.headers.get('Authorization') || '';
  const token = auth.replace(/^Bearer\s+/i, '');
  if (!token) return null;
  const sess = await env.AUTH_KV.get(`sess:${token}`);
  return sess ? JSON.parse(sess).username : null;
}
function copyLog(state, entry) {
  state.log = state.log || [];
  state.log.unshift(Object.assign({ at: new Date().toISOString() }, entry));
  state.log = state.log.slice(0, 50);
}
async function copyFetchLeader() {
  const r = await fetch(UPSTREAM, { headers: { 'User-Agent': 'kerong-radar/1.0' }, signal: AbortSignal.timeout(10000) });
  if (!r.ok) throw new Error('上游 HTTP ' + r.status);
  const d = await r.json();
  if (d.id !== 2 || !Array.isArray(d.positions)) throw new Error('上游数据异常');
  return d;
}
async function copyFetchFilters(env, keys) {
  const cached = await copyGetJson(env, 'copy:exchangeinfo', null);
  if (cached && cached.at && Date.now() - cached.at < 24 * 3600 * 1000) return cached.filters;
  const info = await bnTryHosts(keys, 'GET', '/fapi/v1/exchangeInfo', {}, false);
  const filters = {};
  for (const s of info.symbols || []) {
    if (s.quoteAsset !== 'USDT' || s.contractType !== 'PERPETUAL') continue;
    const lot = (s.filters || []).find(x => x.filterType === 'LOT_SIZE');
    const notional = (s.filters || []).find(x => x.filterType === 'MIN_NOTIONAL');
    filters[s.symbol] = {
      stepSize: lot ? parseFloat(lot.stepSize) : 0,
      minQty: lot ? parseFloat(lot.minQty) : 0,
      minNotional: notional ? parseFloat(notional.notional) : 5,
    };
  }
  await env.AUTH_KV.put('copy:exchangeinfo', JSON.stringify({ at: Date.now(), filters }));
  return filters;
}

/* ===== 交易所适配层：引擎只认统一形状，币安/欧易各自翻译 =====
   统一形状：
   - 账户 { avail, balance, positions: [{symbol(币安式，如 BTCUSDT), qtySigned(币安数量单位，带符号), entryPrice, markPrice, uPnl}] }
   - 过滤器 { SYMBOL: { stepSize, minQty, minNotional, okx?: {instId, ctVal, lotSz, scale} } }（stepSize 等均为币安数量单位） */
function copyExch(keys) { return keys && keys.exchange === 'okx' ? 'okx' : 'binance'; }
async function copyFetchFiltersX(env, keys) {
  if (copyExch(keys) === 'okx') return okxFetchFilters(env, keys);
  return copyFetchFilters(env, keys);
}
async function okxFetchInstruments(env, keys) {
  const cached = await copyGetJson(env, 'copy:okx-instruments', null);
  if (cached && cached.at && Date.now() - cached.at < 24 * 3600 * 1000) return cached.map;
  const host = (keys && keys.host) || OKX_HOSTS[0];
  const r = await fetch(host + '/api/v5/public/instruments?instType=SWAP', { headers: { 'User-Agent': 'kerong-radar-copy/1.0' }, signal: AbortSignal.timeout(15000) });
  if (!r.ok) throw new Error('欧易合约列表 HTTP ' + r.status);
  const d = await r.json();
  if (d.code !== '0') throw new Error('欧易合约列表异常：' + (d.msg || d.code));
  const map = {};
  for (const it of d.data || []) {
    if (it.state !== 'live' || it.settleCcy !== 'USDT') continue;
    map[it.instId] = { ctVal: parseFloat(it.ctVal), lotSz: parseFloat(it.lotSz), minSz: parseFloat(it.minSz) };
  }
  await env.AUTH_KV.put('copy:okx-instruments', JSON.stringify({ at: Date.now(), map }));
  return map;
}
async function okxFetchFilters(env, keys) {
  const inst = await okxFetchInstruments(env, keys);
  const filters = {};
  for (const instId in inst) {
    const m = inst[instId];
    const symbol = instId.replace(/-USDT-SWAP$/, '') + 'USDT';
    filters[symbol] = { stepSize: m.lotSz * m.ctVal, minQty: m.minSz * m.ctVal, minNotional: 3, okx: { instId, ctVal: m.ctVal, lotSz: m.lotSz, scale: 1 } };
    // 币安 1000 前缀品种（1000PEPEUSDT）：欧易是 PEPE-USDT-SWAP，数量单位差 1000 倍，登记别名
    const alias = '1000' + symbol;
    if (!filters[alias]) {
      filters[alias] = { stepSize: (m.lotSz * m.ctVal) / 1000, minQty: (m.minSz * m.ctVal) / 1000, minNotional: 3, okx: { instId, ctVal: m.ctVal, lotSz: m.lotSz, scale: 1000 } };
    }
  }
  return filters;
}
async function copyFetchAccountX(env, keys) {
  if (copyExch(keys) === 'okx') return okxFetchAccount(env, keys);
  const balances = await bnTryHosts(keys, 'GET', '/fapi/v2/balance', {}, true);
  const usdt = (balances || []).find(b => b.asset === 'USDT');
  if (!usdt) throw new Error('账户里没有 USDT 合约余额（或密钥没有合约读取权限）');
  const posRisk = await bnTryHosts(keys, 'GET', '/fapi/v2/positionRisk', {}, true);
  const positions = [];
  for (const pr of posRisk || []) {
    const amt = parseFloat(pr.positionAmt);
    if (!amt) continue;
    positions.push({ symbol: pr.symbol, qtySigned: amt, entryPrice: parseFloat(pr.entryPrice), markPrice: parseFloat(pr.markPrice) || 0, uPnl: parseFloat(pr.unRealizedProfit) || 0, liqPrice: parseFloat(pr.liquidationPrice) || 0 });
  }
  return { avail: parseFloat(usdt.availableBalance), balance: parseFloat(usdt.balance), positions };
}
async function okxFetchAccount(env, keys) {
  const bal = await okxTryHosts(keys, 'GET', '/api/v5/account/balance', null);
  const details = (bal.data && bal.data[0] && bal.data[0].details) || [];
  const usdt = details.find(x => x.ccy === 'USDT');
  if (!usdt) throw new Error('欧易账户里没有 USDT（或密钥没有读取权限）');
  const inst = await okxFetchInstruments(env, keys);
  const posRes = await okxTryHosts(keys, 'GET', '/api/v5/account/positions?instType=SWAP', null);
  const byInst = {};
  for (const p of posRes.data || []) {
    const m = inst[p.instId];
    if (!m) continue;
    const contracts = okxSignedContracts(p, keys.posMode);
    if (!contracts) continue;
    const cur = byInst[p.instId] || { contracts: 0, entryNotional: 0, markPrice: 0, uPnl: 0, liqPx: 0, liqContracts: 0 };
    cur.entryNotional += Math.abs(contracts) * m.ctVal * (parseFloat(p.avgPx) || 0);
    cur.contracts += contracts;
    cur.markPrice = parseFloat(p.markPx) || cur.markPrice;
    cur.uPnl += parseFloat(p.upl) || 0;
    if (Math.abs(contracts) >= Math.abs(cur.liqContracts)) { cur.liqPx = parseFloat(p.liqPx) || 0; cur.liqContracts = contracts; }
    byInst[p.instId] = cur;
  }
  const positions = [];
  for (const instId in byInst) {
    const m = inst[instId];
    const agg = byInst[instId];
    const absContracts = Math.abs(agg.contracts);
    positions.push({
      symbol: instId.replace(/-USDT-SWAP$/, '') + 'USDT',
      qtySigned: agg.contracts * m.ctVal,
      entryPrice: absContracts > 0 ? agg.entryNotional / (absContracts * m.ctVal) : 0,
      markPrice: agg.markPrice,
      uPnl: agg.uPnl,
      liqPrice: agg.liqPx || 0,
    });
  }
  return { avail: parseFloat(usdt.availBal || usdt.availEq || 0), balance: parseFloat(usdt.eq || 0), positions };
}
// 欧易别名对齐：带单员的 1000 前缀品种在欧易账户里是无前缀品种，数量差 1000 倍、价格差 1000 倍
function okxAliasAdjust(positions, wantedSyms) {
  for (const pr of positions) {
    const alias = '1000' + pr.symbol;
    if (wantedSyms.has(alias) && !wantedSyms.has(pr.symbol)) {
      pr.symbol = alias;
      pr.qtySigned = pr.qtySigned / 1000;
      pr.entryPrice = pr.entryPrice * 1000;
      pr.markPrice = pr.markPrice * 1000;
      if (pr.liqPrice) pr.liqPrice = pr.liqPrice * 1000;
    }
  }
}
async function copyEnsureLevX(env, keys, symbol, lev, filter) {
  if (copyExch(keys) === 'okx') {
    const meta = filter && filter.okx;
    if (!meta) return;
    try {
      await okxTryHosts(keys, 'POST', '/api/v5/account/set-leverage', { instId: meta.instId, lever: String(lev), mgnMode: 'cross' });
    } catch (e) {
      if (keys.posMode === 'long_short_mode') {
        try { await okxTryHosts(keys, 'POST', '/api/v5/account/set-leverage', { instId: meta.instId, lever: String(lev), mgnMode: 'cross', posSide: 'long' }); } catch (e2) { /* 忽略 */ }
        try { await okxTryHosts(keys, 'POST', '/api/v5/account/set-leverage', { instId: meta.instId, lever: String(lev), mgnMode: 'cross', posSide: 'short' }); } catch (e2) { /* 忽略 */ }
      }
      // 设杠杆失败不挡下单：账户现有杠杆可能已够用，订单本身会再校验
    }
    return;
  }
  try { await bnTryHosts(keys, 'POST', '/fapi/v1/marginType', { symbol, marginType: 'CROSSED' }, true); } catch (e) { if (e.code !== -4046) throw e; }
  try { await bnTryHosts(keys, 'POST', '/fapi/v1/leverage', { symbol, leverage: lev }, true); } catch (e) { if (e.code !== -4059) throw e; }
}
async function copyPlaceOrderX(env, keys, intent, filter, mark) {
  if (copyExch(keys) === 'okx') {
    const meta = filter && filter.okx;
    if (!meta) throw new Error('欧易没有这个品种的 USDT 永续，跳过');
    const contracts = okxToContracts(intent.qty * meta.scale, meta);
    if (!contracts || contracts <= 0) throw new Error('换算成欧易张数后太小，跳过');
    const body = { instId: meta.instId, tdMode: 'cross', side: intent.orderSide.toLowerCase(), ordType: 'market', sz: String(contracts) };
    const posSide = okxPosSideFor(keys.posMode, intent.orderSide, intent.reduceOnly);
    if (posSide) body.posSide = posSide;
    else if (intent.reduceOnly) body.reduceOnly = true;
    const res = await okxTryHosts(keys, 'POST', '/api/v5/trade/order', body);
    const o = (res.data || [])[0] || {};
    if (o.sCode && o.sCode !== '0') { const err = new Error(o.sMsg || '欧易下单被拒'); err.code = o.sCode; throw err; }
    let execQty = intent.qty;
    let avgPrice = mark || 0;
    try {
      const det = await okxTryHosts(keys, 'GET', '/api/v5/trade/order?instId=' + encodeURIComponent(meta.instId) + '&ordId=' + encodeURIComponent(o.ordId), null);
      const d0 = (det.data || [])[0];
      if (d0) {
        const filled = Math.abs(parseFloat(d0.accFillSz) || 0);
        if (filled > 0) execQty = filled * meta.ctVal / meta.scale;
        if (parseFloat(d0.avgPx) > 0) avgPrice = parseFloat(d0.avgPx) * meta.scale;
      }
    } catch (e) { /* 成交明细拉不到不影响下单结果，日志用请求量和标记价 */ }
    return { orderId: o.ordId, execQty, avgPrice };
  }
  const params = { symbol: intent.symbol, side: intent.orderSide, type: 'MARKET', quantity: String(intent.qty), newClientOrderId: 'radar' + Date.now() + Math.floor(Math.random() * 1000) };
  if (intent.reduceOnly) params.reduceOnly = 'true';
  const res = await bnTryHosts(keys, 'POST', '/fapi/v1/order', params, true);
  const execQty = parseFloat(res.executedQty || intent.qty);
  const avg = parseFloat(res.avgPrice || 0) || (parseFloat(res.cumQuote || 0) > 0 && execQty > 0 ? parseFloat(res.cumQuote) / execQty : (mark || 0));
  return { orderId: res.orderId, execQty, avgPrice: avg };
}
async function runCopyExecutor(env, username, opts) {
  opts = opts || {};
  const keys = await copyGetJson(env, `copy:${username}:keys`, null);
  if (!keys) return { ran: false, reason: '未绑定密钥' };
  const hostAtLoad = keys.host; // 本轮结束时只有 host 真变了才回写 keys
  const settings = await copyGetJson(env, `copy:${username}:settings`, null) ||
    { capitalCap: 300, anchorLeader: 380000, anchorMine: 50, anchorRatio: 50 / 380000, leverageMode: 'fixed', fixedLeverage: 5, enabled: false, dryRun: true };
  if (!settings.enabled && !opts.manual) return { ran: false, reason: '未启用' };
  const state = await copyGetJson(env, `copy:${username}:state`, { log: [] });
  // 止盈止损与锁定（手动平仓/止盈/止损后锁定该仓，带单员完全平掉才解锁）：单独存 guards，面板接口也会读写
  const guards = await copyGetJson(env, `copy:${username}:guards`, { tpsl: {}, locked: {} });
  if (!guards.tpsl) guards.tpsl = {};
  if (!guards.locked) guards.locked = {};
  let guardsChanged = false;
  const runAt = new Date().toISOString();
  let ordersPlaced = 0;
  let changed = !!opts.manual; // 手动触发的一轮必落盘，状态页立刻能看到最新持仓
  try {
    // 三路拉取互相独立，并行发（以前串行一路等一路，语音触发的即时轮次白白多等几秒）
    const [leader, acct, filters] = await Promise.all([copyFetchLeader(), copyFetchAccountX(env, keys), copyFetchFiltersX(env, keys)]);
    if (copyExch(keys) === 'okx') okxAliasAdjust(acct.positions, new Set((leader.positions || []).map(p => p.symbol)));
    const avail = acct.avail;
    const marks = {};
    (leader.positions || []).forEach(p => { marks[p.symbol] = p.markPrice; });
    // 账户实际仓位（带符号），只管理「带单员当前持有 ∪ 历史跟过的」品种，避免碰用户自己手动开的其他仓
    const tracked = new Set(Object.keys(state.mirrored || {}));
    (leader.positions || []).forEach(p => tracked.add(p.symbol + '_' + p.side));
    const actual = {};
    const posSnapshot = [];
    for (const pr of acct.positions) {
      const amt = pr.qtySigned;
      if (!amt) continue;
      const side = amt > 0 ? 'LONG' : 'SHORT';
      const key = pr.symbol + '_' + side;
      const mark = pr.markPrice || marks[pr.symbol] || 0;
      if (mark) marks[pr.symbol] = mark;
      posSnapshot.push({ symbol: pr.symbol, side, qty: Math.abs(amt), entryPrice: pr.entryPrice, markPrice: mark, unrealizedPnl: pr.uPnl, liqPrice: pr.liqPrice || 0, managed: tracked.has(key) });
      if (tracked.has(key)) actual[key] = { symbol: pr.symbol, side, qty: amt, markPrice: mark };
    }
    // 只比对稳定字段（品种/方向/数量/均价）：标记价和浮盈每分钟都在抖，算进比较会让 state 每轮必写、白烧 KV put 额度
    const snapStable = s => JSON.stringify((s || []).map(p => [p.symbol, p.side, p.qty, p.entryPrice]));
    if (snapStable(state.positions) !== snapStable(posSnapshot)) changed = true; // 仓位真的变了才落盘，免得面板一直显示旧数量
    state.positions = posSnapshot;
    state.account = { usdtAvailable: avail, usdtBalance: acct.balance };
    // 解锁：带单员已经完全平掉的锁定仓，解除锁定并清掉它的止盈止损（他下次重开会正常跟）
    const leaderKeys = new Set((leader.positions || []).map(p => p.symbol + '_' + p.side));
    for (const k in guards.locked) {
      if (!leaderKeys.has(k)) {
        delete guards.locked[k];
        delete guards.tpsl[k];
        guardsChanged = true;
        copyLog(state, { action: '解锁', note: k.replace('_', ' ') + '：带单员已平仓，解除锁定' });
        changed = true;
      }
    }
    // 清掉残留止盈止损：仓位已不在（带单员平了、我们也平了）时旧设置还留着，会在下次同品种同方向开仓时误触发
    // （2026-11-21 教训：BTC 空单刚跟上就被一个来历不明的残留止盈平掉——止盈止损只能在持仓时设，仓位没了就该跟着清）
    for (const k in guards.tpsl) {
      if (!leaderKeys.has(k) && !actual[k]) {
        const g = guards.tpsl[k] || {};
        delete guards.tpsl[k];
        guardsChanged = true;
        copyLog(state, { action: '护栏清理', note: k.replace('_', ' ') + '：仓位已不在，清掉残留止盈止损（止盈 ' + (g.tp || '—') + ' / 止损 ' + (g.sl || '—') + '）' });
        changed = true;
      }
    }
    // 止盈止损检查（每分钟一轮按标记价判断）+ 已锁定仓位还开着时重试平仓
    for (const k in actual) {
      const a = actual[k];
      let reason = null;
      if (guards.locked[k]) reason = 'lock';
      else {
        const hit = copyTpSlHit(a.side, a.markPrice, guards.tpsl[k]);
        if (hit) reason = hit; // 'tp' | 'sl'
      }
      if (!reason) continue;
      const g = guards.tpsl[k] || {};
      const note = reason === 'tp' ? '止盈触发（设 ' + g.tp + '，标记价 ' + a.markPrice + '）'
        : reason === 'sl' ? '止损触发（设 ' + g.sl + '，标记价 ' + a.markPrice + '）'
        : '已锁定仓位仍未平掉，再次尝试平仓';
      const f = filters[a.symbol] || {};
      const q = copyRoundStep(Math.abs(a.qty), f.stepSize) || Math.abs(a.qty);
      if (settings.dryRun) {
        copyLog(state, { action: '演练', symbol: a.symbol, side: a.side, kind: 'CLOSE', qty: q, price: a.markPrice, note: note + '（演练模式，未真实下单）' });
        changed = true;
        continue;
      }
      try {
        const res = await copyPlaceOrderX(env, keys, { symbol: a.symbol, side: a.side, orderSide: a.qty > 0 ? 'SELL' : 'BUY', qty: q, reduceOnly: true }, f, a.markPrice);
        copyLog(state, { action: reason === 'tp' ? '止盈平仓' : reason === 'sl' ? '止损平仓' : '平仓', symbol: a.symbol, side: a.side, kind: 'CLOSE', qty: res.execQty, price: res.avgPrice, note, orderId: res.orderId });
        ordersPlaced++;
        delete actual[k]; // 已平掉，别让下面的对账又对它下单
        if (reason === 'tp' || reason === 'sl') {
          guards.locked[k] = { at: runAt, reason };
          delete guards.tpsl[k];
          guardsChanged = true;
        }
      } catch (e) {
        copyLog(state, { action: '平仓失败', symbol: a.symbol, side: a.side, kind: 'CLOSE', qty: q, note: note + '：' + (e.code ? '[' + e.code + '] ' : '') + e.message });
      }
      changed = true;
    }
    // 目标仓位 + 保证金护栏：仓位大小按双方权益比例定（他权益数据异常时回落锚定比例），
    // 护栏只在预计占用超过可用余额 95% 时等比缩小兜底，不再决定仓位大小
    const sizing = copySizingRatio(settings, acct.balance, leader);
    if (sizing.source !== state.sizingSource) {
      copyLog(state, { action: '仓位比例', note: sizing.source === 'equity'
        ? '按权益比例：我方权益 ' + Math.round(acct.balance) + ' U ÷ 他权益 ' + Math.round(parseFloat(leader.equity)) + ' U，比例约 1/' + Math.round(1 / sizing.ratio)
        : '他权益数据异常或过小，本轮起回落锚定比例 1/' + Math.round(1 / sizing.ratio) });
      state.sizingSource = sizing.source;
      changed = true;
    }
    state.sizing = { source: sizing.source, ratio: sizing.ratio, ourEquity: acct.balance, leaderEquity: parseFloat(leader.equity) || null };
    const fullDesired = copyDesiredPositions(leader.positions, sizing.ratio);
    // 事件驱动（2026-11-21 用户拍板）：只在他仓位变化时对齐，他不动就不动，比例漂移不补开
    const curLeader = {};
    for (const p of leader.positions || []) curLeader[p.symbol + '_' + p.side] = (p.side === 'LONG' ? 1 : -1) * p.quantity;
    const ev = copyEventDesired(fullDesired, actual, curLeader, state.prevLeader || null, state.followPending || {});
    let desired = ev.desired;
    for (const k in guards.locked) delete desired[k]; // 锁定的仓不再跟回
    for (const k in desired) if (COPY_SKIP_SYMBOLS.has(desired[k].symbol)) delete desired[k]; // 跳过名单的品种不跟（欧易没该合约），不下单、不记失败、不设杠杆
    // pending 修剪：已经开出仓的（actual 里有了）摘掉，只留还没开出且他还持有的
    const newPending = {};
    for (const k in ev.pending) if (!actual[k] && curLeader[k]) newPending[k] = true;
    if (JSON.stringify(state.prevLeader || null) !== JSON.stringify(ev.prevLeader) || JSON.stringify(state.followPending || {}) !== JSON.stringify(newPending)) changed = true;
    state.prevLeader = ev.prevLeader;
    state.followPending = newPending;
    if (ev.baseline) {
      copyLog(state, { action: '跟单规则', note: '已切换事件驱动：只在他开仓/加仓/减仓/平仓时动单，他不动时不补开（基线已记录）' });
      changed = true;
    }
    const lev = copyLeverageFor(settings, leader.effectiveLeverage);
    let marginNeed = 0;
    for (const k in desired) marginNeed += Math.abs(desired[k].qty) * (marks[desired[k].symbol] || desired[k].markPrice || 0) / lev;
    // 预算 = 可用余额 + 已跟仓位正占用的保证金：availBal 本来就不含已占用部分，
    // 直接拿它跟全额目标比，会误判“钱不够”把已经开好的仓卖掉（2026-11-15 实盘实测：开仓后 avail 只剩 5.59，护栏按 12% 把仓砍了）
    let committed = 0;
    for (const k in desired) { const a = actual[k]; if (a) committed += Math.abs(a.qty) * (marks[a.symbol] || a.markPrice || 0) / lev; }
    const budget = avail + committed;
    if (marginNeed > budget * 0.95 && marginNeed > 0) {
      const scale = (budget * 0.95) / marginNeed;
      for (const k in desired) desired[k].qty *= scale;
      copyLog(state, { action: '护栏', note: '可用保证金不足以全额镜像，已按 ' + Math.round(scale * 100) + '% 比例缩小目标仓位' });
      changed = true;
    }
    const intents = copyComputeOrders(desired, actual, marks, filters);
    const levSetDone = {};
    // 杠杆每轮先对齐到设定值（用户 2026-11-20 拍板：固定 20 倍、全仓）：不只开仓那一轮设，
    // 已开着的仓本轮也要调到位，否则改了设置旧仓杠杆不变、保证金还是老样子。
    // 例外：语音/手动触发的即时轮次（opts.manual）跳过全量对齐，只给真正要下的单逐单设（订单循环里有），
    // 省下几秒、语音一响尽快成交；全量对齐由每分钟的定时轮次照旧兜底。
    if (!settings.dryRun && !opts.manual) {
      for (const k in desired) {
        const sym = desired[k].symbol;
        if (levSetDone[sym]) continue;
        levSetDone[sym] = true;
        try { await copyEnsureLevX(env, keys, sym, lev, filters[sym]); } catch (e) { /* 设杠杆失败不挡对账 */ }
      }
    }
    // 下单前实时复核（只管开/加仓单）：本轮开头的持仓快照可能已被并发的另一轮改掉——
    // 一轮跑几十秒、定时轮次会互相重叠，2026-11-21 22:07 就因此把 BTC 重复开了两笔（0.003+0.006）。
    // 真下单前重拉一次账户，按最新持仓重算差额：已对齐的跳过、差额变小的按剩余量下、方向已过的跳过。
    if (!settings.dryRun) {
      const openIntents = intents.filter(x => x.kind === 'OPEN' || x.kind === 'ADJUST');
      if (openIntents.length) {
        try {
          const fresh = await copyFetchAccountX(env, keys);
          if (copyExch(keys) === 'okx') okxAliasAdjust(fresh.positions, new Set((leader.positions || []).map(p => p.symbol)));
          const freshQty = {};
          for (const pr of fresh.positions) {
            if (!pr.qtySigned) continue;
            freshQty[pr.symbol + '_' + (pr.qtySigned > 0 ? 'LONG' : 'SHORT')] = pr.qtySigned;
          }
          for (const it of openIntents) {
            const key = it.symbol + '_' + it.side;
            const target = desired[key] ? desired[key].qty : 0;
            const cur = freshQty[key] || 0;
            const delta = target - cur;
            const intended = it.orderSide === 'BUY' ? 1 : -1;
            if (!delta || Math.sign(delta) !== intended) { it.qty = 0; continue; } // 已对齐或已越过目标：跳过
            const f = filters[it.symbol] || {};
            const rq = copyRoundStepNearest(Math.abs(delta), f.stepSize || 0); // 与计划同一口径就近取整，否则复核会把已按新规取整的量又砍回去
            const mark = marks[it.symbol] || 0;
            if (!rq || (mark && rq * mark < Math.max(f.minNotional || 5, COPY_MIN_ADJUST_NOTIONAL))) { it.qty = 0; continue; }
            if (rq < it.qty) it.qty = rq; // 差额被另一轮吃掉一部分，只下剩余量
            freshQty[key] = cur + intended * it.qty; // 本轮后续同品种单按已下量递减
          }
        } catch (e) { /* 复核失败不挡下单，按原计划走 */ }
      }
    }
    for (const it of intents.slice(0, COPY_MAX_ORDERS_PER_RUN)) {
      if (it.qty <= 0) {
        copyLog(state, { action: '跳过', symbol: it.symbol, side: it.side, kind: it.kind, note: '下单前复核：仓位已对齐（另一轮已下单），跳过重复下单' });
        changed = true;
        continue;
      }
      if (settings.dryRun) {
        copyLog(state, { action: '演练', symbol: it.symbol, side: it.side, kind: it.kind, qty: it.qty, price: marks[it.symbol] || null, note: it.note + '（演练模式，未真实下单）' });
        changed = true;
        continue;
      }
      try {
        if (!levSetDone[it.symbol]) {
          levSetDone[it.symbol] = true;
          await copyEnsureLevX(env, keys, it.symbol, lev, filters[it.symbol]);
        }
        const res = await copyPlaceOrderX(env, keys, it, filters[it.symbol], marks[it.symbol] || 0);
        copyLog(state, { action: '下单', symbol: it.symbol, side: it.side, kind: it.kind, qty: res.execQty, price: res.avgPrice, note: it.note, orderId: res.orderId });
        ordersPlaced++;
      } catch (e) {
        copyLog(state, { action: '下单失败', symbol: it.symbol, side: it.side, kind: it.kind, qty: it.qty, note: (e.code ? '[' + e.code + '] ' : '') + e.message + (String(e.code) === '50119' ? '（注：多集群不一致时订单可能其实已成交，下一轮对账会核对真实持仓）' : '') });
      }
      changed = true;
    }
    if (intents.length > COPY_MAX_ORDERS_PER_RUN) {
      copyLog(state, { action: '护栏', note: '本轮订单数超过上限 ' + COPY_MAX_ORDERS_PER_RUN + '，其余下一轮继续' });
      changed = true;
    }
    // 记录本轮镜像目标（供下一轮 tracked 判断与状态展示）
    state.mirrored = {};
    for (const k in desired) state.mirrored[k] = desired[k].qty;
    state.lastRun = runAt;
    state.lastError = null;
    state.lastLev = lev;
  } catch (e) {
    state.lastRun = runAt;
    state.lastError = (e.code ? '[' + e.code + '] ' : '') + e.message;
    copyLog(state, { action: '异常', note: state.lastError });
    changed = true;
  }
  if (guardsChanged) await env.AUTH_KV.put(`copy:${username}:guards`, JSON.stringify(guards));
  // KV 写节流：有动作/异常必写；否则最多 10 分钟写一次心跳
  const lastWrite = state._lastWrite || 0;
  if (changed || Date.now() - lastWrite > 10 * 60 * 1000) {
    state._lastWrite = Date.now();
    await env.AUTH_KV.put(`copy:${username}:state`, JSON.stringify(state));
  }
  // keys 只在探活切换了 host 时才需要落盘，以前每次写 state 都顺带写一遍，白烧 put 额度
  if (keys.host !== hostAtLoad) await env.AUTH_KV.put(`copy:${username}:keys`, JSON.stringify(keys));
  return { ran: true, ordersPlaced };
}
async function runAllCopyExecutors(env) {
  const users = await copyGetJson(env, 'copy:users', []);
  // cron-users 只是诊断镜像，用户列表没变就不写（以前每轮无条件写一遍，白烧 put 额度）
  try {
    const curUsers = await env.AUTH_KV.get('copy:cron-users');
    if (curUsers !== JSON.stringify(users)) await env.AUTH_KV.put('copy:cron-users', JSON.stringify(users));
  } catch (e) {}
  for (const u of users) {
    try { await runCopyExecutor(env, u, {}); } catch (e) { /* 单个用户失败不影响其他 */ }
  }
}

async function handleCopyBind(req, env) {
  const username = await requireCopyUser(req, env);
  if (!username) return json(req, { ok: false, error: '请先登录本站账号。' }, 401);
  const body = await req.json().catch(() => null);
  if (!body) return json(req, { ok: false, error: '请求格式不对。' });
  const key = String(body.apiKey || '').trim();
  const secret = String(body.apiSecret || '').trim();
  if (!(await rateLimit(env, clientIp(req), 'copybind', 10))) {
    return json(req, { ok: false, error: '绑定尝试太频繁，请 1 小时后再试。' }, 429);
  }
  if (body.exchange === 'okx') return bindOkx(req, env, username, key, secret, String(body.passphrase || ''));
  return bindBinance(req, env, username, key, secret);
}
async function bindBinance(req, env, username, key, secret) {
  if (!/^[A-Za-z0-9]{32,128}$/.test(key) || !/^[A-Za-z0-9]{32,128}$/.test(secret)) {
    return json(req, { ok: false, error: 'API Key / Secret 格式不对（应为 32 位以上字母数字）。' });
  }
  const keys = { exchange: 'binance', key, secret, host: null, boundAt: new Date().toISOString() };
  // 探活：逐个 host 试签名读取合约余额，哪个通存哪个
  let usdt = null;
  let lastErr = null;
  for (const host of COPY_HOSTS) {
    try {
      const balances = await bnFetch(keys, host, 'GET', '/fapi/v2/balance', {}, true);
      usdt = (balances || []).find(b => b.asset === 'USDT');
      keys.host = host;
      lastErr = null;
      break;
    } catch (e) { lastErr = e; }
  }
  if (!keys.host) {
    const msg = lastErr && lastErr.code === -2015 ? '币安拒绝了这把密钥：可能没开合约权限、密钥无效，或 IP 受限（确认创建时不要勾「限制 IP」以外的异常设置）。'
      : lastErr && lastErr.code === -1022 ? 'Secret 不对，签名校验没通过，请重新复制完整的 Secret。'
      : '连不上币安合约接口（' + (lastErr ? lastErr.message : '未知错误') + '），请稍后再试。';
    return json(req, { ok: false, error: msg });
  }
  await env.AUTH_KV.put(`copy:${username}:keys`, JSON.stringify(keys));
  const users = await copyGetJson(env, 'copy:users', []);
  if (!users.includes(username)) { users.push(username); await env.AUTH_KV.put('copy:users', JSON.stringify(users)); }
  const existing = await copyGetJson(env, `copy:${username}:settings`, null);
  if (!existing) {
    await env.AUTH_KV.put(`copy:${username}:settings`, JSON.stringify({ capitalCap: 300, anchorLeader: 380000, anchorMine: 50, anchorRatio: 50 / 380000, leverageMode: 'fixed', fixedLeverage: 5, enabled: false, dryRun: true }));
  }
  return json(req, {
    ok: true, exchange: 'binance', host: keys.host,
    usdtBalance: usdt ? parseFloat(usdt.balance) : null,
    usdtAvailable: usdt ? parseFloat(usdt.availableBalance) : null,
    note: usdt ? '密钥可用，已读取到合约 USDT 余额。' : '密钥签名通过，但账户里没读到 USDT 合约余额（可能还没划转资金到合约账户）。',
  });
}
async function bindOkx(req, env, username, key, secret, passphrase) {
  if (!/^[A-Za-z0-9-]{16,64}$/.test(key) || !/^[A-Za-z0-9]{16,64}$/.test(secret)) {
    return json(req, { ok: false, error: 'API Key / Secret 格式不对（欧易 Key 是带横杠的一串字符，Secret 是 32 位字符）。' });
  }
  if (passphrase.length < 6 || passphrase.length > 64) {
    return json(req, { ok: false, error: '还差 Passphrase：就是你在欧易创建 API 密钥时自己设的那个密码短语；没设过的话，这把密钥不是在欧易建的。' });
  }
  const keys = { exchange: 'okx', key, secret, passphrase, host: null, posMode: null, boundAt: new Date().toISOString() };
  // 探活：逐个 host 试签名读取账户余额，哪个通存哪个
  let usdt = null;
  let lastErr = null;
  for (const host of OKX_HOSTS) {
    try {
      const bal = await okxFetch(keys, host, 'GET', '/api/v5/account/balance', null);
      const details = (bal.data && bal.data[0] && bal.data[0].details) || [];
      usdt = details.find(x => x.ccy === 'USDT') || null;
      keys.host = host;
      lastErr = null;
      break;
    } catch (e) { if (/^5\d{4}$/.test(String(e.code)) && String(e.code) !== '50119') { lastErr = e; break; } if (!lastErr) lastErr = e; }
  }
  if (!keys.host) {
    const c = lastErr && String(lastErr.code);
    const msg = c === '50119' ? '欧易说这把 API Key 不存在：检查 Key 是否复制完整、是不是在欧易实盘账户里创建的（模拟盘的 Key 在这里查不到）。'
      : c === '50113' ? '欧易拒绝了这把密钥（Invalid API Key）：检查 Key 是否复制完整；如果是在模拟盘（Demo）里建的密钥，不能绑实盘。'
      : c === '50105' || c === '50104' ? 'Passphrase 不对：填你创建这把密钥时自己设的密码短语；忘了只能删掉这把密钥重新创建。'
      : c === '50111' ? '欧易说这把密钥的 IP 不在白名单里：创建密钥时「IP 地址」一栏要留空（不限制），或删掉重建一把不限制 IP 的。'
      : c === '50101' ? '这把是模拟盘（Demo trading）的密钥，环境对不上，不能用于实盘绑定，请用实盘账户创建的密钥。'
      : c === '50102' ? '时间戳校验没过（服务器时间差），请稍等一分钟再试。'
      : '连不上欧易接口（' + (lastErr ? lastErr.message : '未知错误') + '），请稍后再试；若反复失败，把这句原样发我。';
    return json(req, { ok: false, error: msg });
  }
  // 读账户配置：持仓模式（单向/双向）与账户等级（1=现货模式，交易不了合约）
  let cfg0 = null;
  try {
    const cfg = await okxFetch(keys, keys.host, 'GET', '/api/v5/account/config', null);
    cfg0 = (cfg.data || [])[0] || null;
  } catch (e) { cfg0 = null; }
  if (cfg0) {
    keys.posMode = cfg0.posMode || null;
    if (cfg0.acctLv === '1') {
      return json(req, { ok: false, error: '密钥能用，但你的欧易账户还是「现货账户」模式，交易不了合约。先去欧易 App：资产 → 设置 → 账户模式，升级为「单币种保证金」或更高，再回来绑定。' });
    }
  }
  await env.AUTH_KV.put(`copy:${username}:keys`, JSON.stringify(keys));
  const users = await copyGetJson(env, 'copy:users', []);
  if (!users.includes(username)) { users.push(username); await env.AUTH_KV.put('copy:users', JSON.stringify(users)); }
  const existing = await copyGetJson(env, `copy:${username}:settings`, null);
  if (!existing) {
    await env.AUTH_KV.put(`copy:${username}:settings`, JSON.stringify({ capitalCap: 300, anchorLeader: 380000, anchorMine: 50, anchorRatio: 50 / 380000, leverageMode: 'fixed', fixedLeverage: 5, enabled: false, dryRun: true }));
  }
  return json(req, {
    ok: true, exchange: 'okx', host: keys.host,
    usdtBalance: usdt ? parseFloat(usdt.eq) : null,
    usdtAvailable: usdt ? parseFloat(usdt.availBal || usdt.availEq || 0) : null,
    note: (usdt ? '欧易密钥可用，已读取到 USDT 余额。' : '欧易密钥签名通过，但账户里没读到 USDT（资金可能还没划到交易账户）。') +
      (keys.posMode === 'long_short_mode' ? ' 检测到你的账户是双向持仓模式，执行器会按净持仓镜像。' : ''),
  });
}
async function handleCopyStatus(req, env) {
  const username = await requireCopyUser(req, env);
  if (!username) return json(req, { ok: false, error: '请先登录本站账号。' }, 401);
  const keys = await copyGetJson(env, `copy:${username}:keys`, null);
  if (!keys) return json(req, { ok: true, bound: false });
  const settings = await copyGetJson(env, `copy:${username}:settings`, null);
  const state = await copyGetJson(env, `copy:${username}:state`, null);
  const guards = await copyGetJson(env, `copy:${username}:guards`, { tpsl: {}, locked: {} });
  return json(req, {
    ok: true, bound: true, exchange: keys.exchange || 'binance', posMode: keys.posMode || null, keyLast4: keys.key.slice(-4), host: keys.host, boundAt: keys.boundAt,
    settings, guards, state: state ? { lastRun: state.lastRun, lastError: state.lastError, account: state.account, positions: state.positions, log: state.log, lastLev: state.lastLev, sizing: state.sizing || null } : null,
  });
}
async function handleCopyHistory(req, env) {
  const username = await requireCopyUser(req, env);
  if (!username) return json(req, { ok: false, error: '请先登录本站账号。' }, 401);
  const keys = await copyGetJson(env, `copy:${username}:keys`, null);
  if (!keys) return json(req, { ok: true, bound: false, rows: [] });
  // 已平仓历史变化慢，KV 缓存 5 分钟，避免页面轮询反复打交易所接口
  const cacheKey = `copy:${username}:history`;
  const cached = await copyGetJson(env, cacheKey, null);
  if (cached && cached.at && Date.now() - cached.at < 5 * 60 * 1000 && Array.isArray(cached.rows)) {
    return json(req, { ok: true, bound: true, exchange: keys.exchange || 'binance', rows: cached.rows });
  }
  let rows = [];
  try {
    if (copyExch(keys) === 'okx') {
      const res = await okxTryHosts(keys, 'GET', '/api/v5/account/positions-history?instType=SWAP&limit=30', null);
      const inst = await okxFetchInstruments(env, keys);
      rows = (res.data || []).map(r => {
        const m = inst[r.instId] || {};
        const ctVal = parseFloat(m.ctVal) || 1;
        const closedContracts = Math.abs(parseFloat(r.closeTotalPos) || 0);
        return {
          symbol: String(r.instId || '').replace(/-USDT-SWAP$/, '') + 'USDT',
          side: r.direction === 'long' ? 'LONG' : 'SHORT',
          qty: closedContracts * ctVal,
          entryPrice: parseFloat(r.openAvgPx) || 0,
          exitPrice: parseFloat(r.closeAvgPx) || 0,
          realizedPnl: parseFloat(r.realizedPnl) || 0,
          openedAt: r.cTime ? new Date(parseInt(r.cTime, 10)).toISOString() : null,
          closedAt: r.uTime ? new Date(parseInt(r.uTime, 10)).toISOString() : null,
        };
      }).filter(x => x.qty > 0);
      rows.sort((a, b) => new Date(b.closedAt || 0) - new Date(a.closedAt || 0));
    }
  } catch (e) {
    // 拉取失败时用旧缓存兜底（哪怕已过期），没有缓存就返回空列表，不让面板卡在读取中
    if (cached && Array.isArray(cached.rows)) return json(req, { ok: true, bound: true, exchange: keys.exchange || 'binance', rows: cached.rows });
    return json(req, { ok: true, bound: true, exchange: keys.exchange || 'binance', rows: [], error: String((e && e.message) || e) });
  }
  await env.AUTH_KV.put(cacheKey, JSON.stringify({ at: Date.now(), rows }));
  return json(req, { ok: true, bound: true, exchange: keys.exchange || 'binance', rows });
}
async function handleCopySettings(req, env) {
  const username = await requireCopyUser(req, env);
  if (!username) return json(req, { ok: false, error: '请先登录本站账号。' }, 401);
  const keys = await copyGetJson(env, `copy:${username}:keys`, null);
  if (!keys) return json(req, { ok: false, error: '请先绑定 API 密钥。' });
  const body = await req.json().catch(() => null);
  if (!body) return json(req, { ok: false, error: '请求格式不对。' });
  const cur = await copyGetJson(env, `copy:${username}:settings`, null) ||
    { capitalCap: 300, anchorLeader: 380000, anchorMine: 50, anchorRatio: 50 / 380000, leverageMode: 'fixed', fixedLeverage: 5, enabled: false, dryRun: true };
  if (body.capitalCap !== undefined) {
    const v = parseFloat(body.capitalCap);
    if (!isFinite(v) || v < 50 || v > 100000) return json(req, { ok: false, error: '跟单资金上限要在 50–100,000 USDT 之间。' });
    cur.capitalCap = v; // 遗留字段：2026-11-18 23:56 起仓位大小改由锚定比例决定，不再用它算仓位，仅保留兼容
  }
  if (body.anchorLeader !== undefined || body.anchorMine !== undefined) {
    const leader = body.anchorLeader !== undefined ? parseFloat(body.anchorLeader) : parseFloat(cur.anchorLeader);
    const mine = body.anchorMine !== undefined ? parseFloat(body.anchorMine) : parseFloat(cur.anchorMine);
    if (!isFinite(leader) || leader < 1000 || leader > 10000000) return json(req, { ok: false, error: '锚定：他的仓位金额要在 1,000–10,000,000 USDT 之间。' });
    if (!isFinite(mine) || mine < 1 || mine > 10000) return json(req, { ok: false, error: '锚定：我方仓位金额要在 1–10,000 USDT 之间。' });
    cur.anchorLeader = leader;
    cur.anchorMine = mine;
    cur.anchorRatio = mine / leader;
  }
  if (body.leverageMode !== undefined) {
    if (!['fixed', 'follow'].includes(body.leverageMode)) return json(req, { ok: false, error: '杠杆模式不对。' });
    cur.leverageMode = body.leverageMode;
  }
  if (body.fixedLeverage !== undefined) {
    const v = parseInt(body.fixedLeverage, 10);
    if (!isFinite(v) || v < 1 || v > 20) return json(req, { ok: false, error: '固定杠杆要在 1–20 倍之间。' });
    cur.fixedLeverage = v;
  }
  if (body.principal !== undefined) {
    const v = parseFloat(body.principal);
    if (!isFinite(v) || v <= 0 || v > 1000000) return json(req, { ok: false, error: '本金要大于 0、最多 1,000,000 USDT。' });
    cur.principal = v; // 本金（累计投入）：面板算总盈亏与收益率用（总盈亏 = 当前权益 − 本金），只展示、不参与仓位计算
  }
  if (body.enabled !== undefined) cur.enabled = !!body.enabled;
  if (body.dryRun !== undefined) cur.dryRun = !!body.dryRun;
  await env.AUTH_KV.put(`copy:${username}:settings`, JSON.stringify(cur));
  return json(req, { ok: true, settings: cur });
}
async function handleCopyRun(req, env) {
  const username = await requireCopyUser(req, env);
  if (!username) return json(req, { ok: false, error: '请先登录本站账号。' }, 401);
  const r = await runCopyExecutor(env, username, { manual: true });
  return json(req, { ok: true, result: r });
}
async function handleCopyCloseAll(req, env) {
  const username = await requireCopyUser(req, env);
  if (!username) return json(req, { ok: false, error: '请先登录本站账号。' }, 401);
  const keys = await copyGetJson(env, `copy:${username}:keys`, null);
  if (!keys) return json(req, { ok: false, error: '请先绑定 API 密钥。' });
  // 先停跟单，防止平完又被下一轮 cron 重新开回去
  const settings = await copyGetJson(env, `copy:${username}:settings`, null);
  if (settings) { settings.enabled = false; await env.AUTH_KV.put(`copy:${username}:settings`, JSON.stringify(settings)); }
  const state = await copyGetJson(env, `copy:${username}:state`, { log: [] });
  const results = [];
  try {
    const acct = await copyFetchAccountX(env, keys);
    if (copyExch(keys) === 'okx') {
      okxAliasAdjust(acct.positions, new Set(Object.keys(state.mirrored || {}).map(k => k.replace(/_(LONG|SHORT)$/, ''))));
    }
    const filters = await copyFetchFiltersX(env, keys);
    const tracked = new Set(Object.keys(state.mirrored || {}));
    for (const pr of acct.positions) {
      const amt = pr.qtySigned;
      if (!amt) continue;
      const side = amt > 0 ? 'LONG' : 'SHORT';
      if (!tracked.has(pr.symbol + '_' + side)) continue; // 只平跟单管的仓，不动用户手动仓
      const f = filters[pr.symbol] || {};
      const q = copyRoundStep(Math.abs(amt), f.stepSize) || Math.abs(amt);
      try {
        const res = await copyPlaceOrderX(env, keys, { symbol: pr.symbol, side, orderSide: amt > 0 ? 'SELL' : 'BUY', qty: q, reduceOnly: true }, f, pr.markPrice);
        results.push({ symbol: pr.symbol, side, qty: q, ok: true, orderId: res.orderId });
        copyLog(state, { action: '一键平仓', symbol: pr.symbol, side, qty: q, note: '用户手动触发一键平仓并停止跟单' });
      } catch (e) {
        results.push({ symbol: pr.symbol, side, qty: q, ok: false, error: e.message });
        copyLog(state, { action: '平仓失败', symbol: pr.symbol, side, qty: q, note: e.message });
      }
    }
    state.mirrored = {};
    state.lastRun = new Date().toISOString();
    state._lastWrite = Date.now();
    await env.AUTH_KV.put(`copy:${username}:state`, JSON.stringify(state));
    if (keys.host) await env.AUTH_KV.put(`copy:${username}:keys`, JSON.stringify(keys));
  } catch (e) {
    return json(req, { ok: false, error: '平仓执行失败：' + e.message });
  }
  return json(req, { ok: true, results, note: '跟单已停止；上面是跟单仓位的平仓结果。' });
}
async function handleCopyTpSl(req, env) {
  const username = await requireCopyUser(req, env);
  if (!username) return json(req, { ok: false, error: '请先登录本站账号。' }, 401);
  const keys = await copyGetJson(env, `copy:${username}:keys`, null);
  if (!keys) return json(req, { ok: false, error: '请先绑定 API 密钥。' });
  const body = await req.json().catch(() => null);
  if (!body || !body.symbol || !['LONG', 'SHORT'].includes(body.side)) return json(req, { ok: false, error: '请求格式不对。' });
  const key = body.symbol + '_' + body.side;
  const tp = body.tp === null || body.tp === undefined || body.tp === '' ? null : parseFloat(body.tp);
  const sl = body.sl === null || body.sl === undefined || body.sl === '' ? null : parseFloat(body.sl);
  if (tp !== null && (!isFinite(tp) || tp <= 0)) return json(req, { ok: false, error: '止盈价不对。' });
  if (sl !== null && (!isFinite(sl) || sl <= 0)) return json(req, { ok: false, error: '止损价不对。' });
  // 方向校验：按最近一轮快照的标记价，多头止盈要在现价上方、止损在下方，空头反过来
  const state = await copyGetJson(env, `copy:${username}:state`, null);
  const pos = ((state && state.positions) || []).find(p => p.symbol === body.symbol && p.side === body.side);
  if (!pos) return json(req, { ok: false, error: '没找到这个仓位（可能刚平掉，刷新页面看看）。' });
  const mark = pos.markPrice || pos.entryPrice || 0;
  if (mark > 0) {
    if (body.side === 'LONG') {
      if (tp !== null && tp <= mark) return json(req, { ok: false, error: '多头止盈价要高于现价（现价约 ' + mark + '）。' });
      if (sl !== null && sl >= mark) return json(req, { ok: false, error: '多头止损价要低于现价（现价约 ' + mark + '）。' });
    } else {
      if (tp !== null && tp >= mark) return json(req, { ok: false, error: '空头止盈价要低于现价（现价约 ' + mark + '）。' });
      if (sl !== null && sl <= mark) return json(req, { ok: false, error: '空头止损价要高于现价（现价约 ' + mark + '）。' });
    }
  }
  const guards = await copyGetJson(env, `copy:${username}:guards`, { tpsl: {}, locked: {} });
  if (!guards.tpsl) guards.tpsl = {};
  if (!guards.locked) guards.locked = {};
  if (tp === null && sl === null) delete guards.tpsl[key];
  else guards.tpsl[key] = { tp, sl };
  await env.AUTH_KV.put(`copy:${username}:guards`, JSON.stringify(guards));
  return json(req, { ok: true, guards });
}
async function handleCopyClosePos(req, env) {
  const username = await requireCopyUser(req, env);
  if (!username) return json(req, { ok: false, error: '请先登录本站账号。' }, 401);
  const keys = await copyGetJson(env, `copy:${username}:keys`, null);
  if (!keys) return json(req, { ok: false, error: '请先绑定 API 密钥。' });
  const body = await req.json().catch(() => null);
  if (!body || !body.symbol || !['LONG', 'SHORT'].includes(body.side)) return json(req, { ok: false, error: '请求格式不对。' });
  const key = body.symbol + '_' + body.side;
  const state = await copyGetJson(env, `copy:${username}:state`, { log: [] });
  try {
    const acct = await copyFetchAccountX(env, keys);
    if (copyExch(keys) === 'okx') {
      okxAliasAdjust(acct.positions, new Set(Object.keys(state.mirrored || {}).map(k => k.replace(/_(LONG|SHORT)$/, ''))));
    }
    const filters = await copyFetchFiltersX(env, keys);
    const pr = (acct.positions || []).find(p => p.symbol === body.symbol && p.qtySigned !== 0 && (p.qtySigned > 0 ? 'LONG' : 'SHORT') === body.side);
    if (!pr) return json(req, { ok: false, error: '账户里没找到这个仓位（可能已经平掉了）。' });
    const amt = pr.qtySigned;
    const f = filters[pr.symbol] || {};
    const q = copyRoundStep(Math.abs(amt), f.stepSize) || Math.abs(amt);
    const res = await copyPlaceOrderX(env, keys, { symbol: pr.symbol, side: body.side, orderSide: amt > 0 ? 'SELL' : 'BUY', qty: q, reduceOnly: true }, f, pr.markPrice);
    // 锁定：带单员这笔仓没平完之前，执行器不会再把这个仓跟回来
    const guards = await copyGetJson(env, `copy:${username}:guards`, { tpsl: {}, locked: {} });
    if (!guards.tpsl) guards.tpsl = {};
    if (!guards.locked) guards.locked = {};
    guards.locked[key] = { at: new Date().toISOString(), reason: 'manual' };
    delete guards.tpsl[key];
    await env.AUTH_KV.put(`copy:${username}:guards`, JSON.stringify(guards));
    copyLog(state, { action: '手动平仓', symbol: pr.symbol, side: body.side, qty: res.execQty, price: res.avgPrice, note: '用户在面板手动平仓，已锁定：带单员平掉这笔之前不再跟回', orderId: res.orderId });
    state.lastRun = new Date().toISOString();
    state._lastWrite = Date.now();
    await env.AUTH_KV.put(`copy:${username}:state`, JSON.stringify(state));
    if (keys.host) await env.AUTH_KV.put(`copy:${username}:keys`, JSON.stringify(keys));
    return json(req, { ok: true, qty: res.execQty, price: res.avgPrice });
  } catch (e) {
    return json(req, { ok: false, error: '平仓失败：' + (e.code ? '[' + e.code + '] ' : '') + e.message });
  }
}
async function handleCopyUnbind(req, env) {
  const username = await requireCopyUser(req, env);
  if (!username) return json(req, { ok: false, error: '请先登录本站账号。' }, 401);
  await env.AUTH_KV.delete(`copy:${username}:keys`);
  await env.AUTH_KV.delete(`copy:${username}:settings`);
  await env.AUTH_KV.delete(`copy:${username}:state`);
  const users = await copyGetJson(env, 'copy:users', []);
  await env.AUTH_KV.put('copy:users', JSON.stringify(users.filter(u => u !== username)));
  return json(req, { ok: true });
}

export default {
  async scheduled(event, env, ctx) {
    ctx.waitUntil((async () => {
      await copyHeartbeat(env);
      await runAllCopyExecutors(env);
    })());
  },
  async fetch(req, env) {
    if (req.method === 'OPTIONS') {
      return new Response(null, { headers: corsHeaders(req) });
    }
    const url = new URL(req.url);
    // 直连接口不依赖 KV，放前面
    if (req.method === 'GET' && url.pathname === '/api/radar') return handleRadar(req);
    if (!env.AUTH_KV) {
      return json(req, { ok: false, error: '后端 KV 未绑定，请在 Worker 设置里绑定 AUTH_KV。' }, 500);
    }
    try {
      if (req.method === 'POST' && url.pathname === '/api/register') return handleRegister(req, env);
      if (req.method === 'POST' && url.pathname === '/api/login') return handleLogin(req, env);
      if (req.method === 'POST' && url.pathname === '/api/logout') return handleLogout(req, env);
      if (req.method === 'GET' && url.pathname === '/api/me') return handleMe(req, env);
      if (req.method === 'GET' && url.pathname === '/api/cronhb') {
        const hb = await env.AUTH_KV.get('copy:cron-hb');
        const users = await env.AUTH_KV.get('copy:cron-users');
        return json(req, { ok: true, cronHb: hb, cronUsers: users });
      }
      if (req.method === 'POST' && url.pathname === '/api/copy/tick') {
        const tickToken = req.headers.get('x-tick-token') || '';
        if (!env.TICK_TOKEN || tickToken !== env.TICK_TOKEN) {
          return json(req, { ok: false, error: 'tick token 不对。' }, 403);
        }
        await copyHeartbeat(env);
        await runAllCopyExecutors(env);
        return json(req, { ok: true });
      }
      if (req.method === 'POST' && url.pathname === '/api/copy/bind') return handleCopyBind(req, env);
      if (req.method === 'GET' && url.pathname === '/api/copy/status') return handleCopyStatus(req, env);
      if (req.method === 'GET' && url.pathname === '/api/copy/history') return handleCopyHistory(req, env);
      if (req.method === 'POST' && url.pathname === '/api/copy/settings') return handleCopySettings(req, env);
      if (req.method === 'POST' && url.pathname === '/api/copy/run') return handleCopyRun(req, env);
      if (req.method === 'POST' && url.pathname === '/api/copy/closeall') return handleCopyCloseAll(req, env);
      if (req.method === 'POST' && url.pathname === '/api/copy/tpsl') return handleCopyTpSl(req, env);
      if (req.method === 'POST' && url.pathname === '/api/copy/closepos') return handleCopyClosePos(req, env);
      if (req.method === 'POST' && url.pathname === '/api/copy/unbind') return handleCopyUnbind(req, env);
      return json(req, { ok: false, error: '接口不存在。' }, 404);
    } catch (e) {
      return json(req, { ok: false, error: '服务器开小差了，请稍后再试。' }, 500);
    }
  },
};

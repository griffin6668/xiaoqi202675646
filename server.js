'use strict';

// 密码哈希是 CPU 密集操作，扩大线程池，避免几百人集中登录时排队
process.env.UV_THREADPOOL_SIZE = process.env.UV_THREADPOOL_SIZE || '16';

const http = require('http');
const fs = require('fs');
const os = require('os');
const path = require('path');
const zlib = require('zlib');
const crypto = require('crypto');

const ROOT = __dirname;
const PUBLIC_DIR = path.join(ROOT, 'public');
const DATA_DIR = path.join(ROOT, 'data');
const DB_FILE = path.join(DATA_DIR, 'db.json');

const PORT = Number(process.env.PORT) || 3000;
const HOST = process.env.HOST || '0.0.0.0';
const TOKEN_TTL = 7 * 24 * 3600 * 1000;       // 登录有效期：7 天
const LOGIN_WINDOW = 10 * 60 * 1000;          // 登录失败统计窗口
const LOGIN_MAX_FAIL = 10;                    // 单 IP 窗口内最大失败次数
const SCRYPT_OPTS = { N: 8192, r: 8, p: 1 };

const LEVELS = [
  { id: 'L1', name: '决策层', desc: '集团战略与重大决策' },
  { id: 'L2', name: '管理层', desc: '区域 / 部门负责人' },
  { id: 'L3', name: '主管层', desc: '业务主管与组长' },
  { id: 'L4', name: '执行层', desc: '一线执行同事' },
];

const DEFAULT_ADMIN = {
  name: '系统管理员',
  phone: process.env.ADMIN_PHONE || '13900000000',
  password: process.env.ADMIN_PASSWORD || 'admin888',
};

// 配置了 Supabase 就用云端存储（部署到免费平台时使用），否则写本地文件
const SUPABASE_URL = (process.env.SUPABASE_URL || '').replace(/\/+$/, '');
const SUPABASE_KEY = process.env.SUPABASE_KEY || '';
const CLOUD = !!(SUPABASE_URL && SUPABASE_KEY);
const TABLE = 'app_state';

/* --------------------------------- 密码与令牌 -------------------------------- */

function hashPasswordSync(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const key = crypto.scryptSync(password, salt, 32, SCRYPT_OPTS).toString('hex');
  return 'scrypt$' + salt + '$' + key;
}

function scryptAsync(password, salt) {
  return new Promise((resolve, reject) => {
    crypto.scrypt(password, salt, 32, SCRYPT_OPTS, (err, key) => (err ? reject(err) : resolve(key)));
  });
}

async function verifyPassword(password, stored) {
  if (!stored || typeof stored !== 'string') return false;
  const parts = stored.split('$');
  if (parts.length !== 3 || parts[0] !== 'scrypt') return false;
  const key = await scryptAsync(password, parts[1]);
  const expected = Buffer.from(parts[2], 'hex');
  if (expected.length !== key.length) return false;
  return crypto.timingSafeEqual(expected, key);
}

// 令牌无状态签名：服务重启后依然有效，不占用内存，可支撑任意人数
function signToken(payload) {
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const mac = crypto.createHmac('sha256', db.secret).update(body).digest('base64url');
  return body + '.' + mac;
}

function verifyToken(token) {
  const idx = token.indexOf('.');
  if (idx <= 0) return null;
  const body = token.slice(0, idx);
  const mac = token.slice(idx + 1);
  const expected = crypto.createHmac('sha256', db.secret).update(body).digest('base64url');
  const a = Buffer.from(mac);
  const b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  try {
    const payload = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
    if (!payload || typeof payload.exp !== 'number' || payload.exp < Date.now()) return null;
    return payload;
  } catch {
    return null;
  }
}

/* ---------------------------------- 数据层 --------------------------------- */

let db = null;
let saveChain = Promise.resolve();

function writeFileAtomic(data) {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  const tmp = DB_FILE + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(data, null, 2), 'utf8');
  fs.renameSync(tmp, DB_FILE); // 原子替换，避免写入中断损坏数据
}

function snapshot() {
  return JSON.parse(JSON.stringify(db));
}

async function fetchWithRetry(url, options, attempts = 3) {
  let lastErr;
  for (let i = 0; i < attempts; i++) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 10000);
    try {
      const res = await fetch(url, { ...options, signal: controller.signal });
      clearTimeout(timer);
      if (res.status >= 500 && i < attempts - 1) { await new Promise((r) => setTimeout(r, 400 * (i + 1))); continue; }
      return res;
    } catch (err) {
      clearTimeout(timer);
      lastErr = err;
      if (i < attempts - 1) await new Promise((r) => setTimeout(r, 400 * (i + 1)));
    }
  }
  throw lastErr || new Error('网络请求失败');
}

const remoteHeaders = {
  apikey: SUPABASE_KEY,
  Authorization: 'Bearer ' + SUPABASE_KEY,
  'Content-Type': 'application/json',
};

async function remoteLoad() {
  const res = await fetchWithRetry(`${SUPABASE_URL}/rest/v1/${TABLE}?select=data&id=eq.1`, {
    headers: { ...remoteHeaders, Accept: 'application/json' },
  });
  if (!res.ok) {
    const text = await res.text().catch(() => '');
    throw new Error(`读取云端数据失败 HTTP ${res.status} ${text.slice(0, 200)}`);
  }
  const rows = await res.json();
  return Array.isArray(rows) && rows[0] ? rows[0].data : null;
}

async function remoteSave(data) {
  const res = await fetchWithRetry(`${SUPABASE_URL}/rest/v1/${TABLE}`, {
    method: 'POST',
    headers: { ...remoteHeaders, Prefer: 'resolution=merge-duplicates,return=minimal' },
    body: JSON.stringify([{ id: 1, data, updated_at: new Date().toISOString() }]),
  });
  if (!res.ok) {
    const text = await res.text().catch(() => '');
    throw new Error(`写入云端数据失败 HTTP ${res.status} ${text.slice(0, 200)}`);
  }
}

// 串行化写入：多次修改按顺序落盘，不会互相覆盖
function persist() {
  const data = snapshot();
  const next = saveChain.then(() => (CLOUD ? remoteSave(data) : writeFileAtomic(data)));
  saveChain = next.catch((err) => console.error('[persist]', err.message));
  return next;
}

function ensureSchema(d) {
  let changed = false;
  if (!d.secret) { d.secret = crypto.randomBytes(32).toString('hex'); changed = true; }
  if (!d.levels || !d.levels.length) { d.levels = LEVELS; changed = true; }
  if (!d.admin) {
    d.admin = { name: DEFAULT_ADMIN.name, phone: DEFAULT_ADMIN.phone, passwordHash: hashPasswordSync(DEFAULT_ADMIN.password), mustChangePassword: false };
    changed = true;
  }
  if (!d.admin.passwordHash) {
    d.admin.passwordHash = hashPasswordSync(DEFAULT_ADMIN.password);
    changed = true;
  }
  if (typeof d.admin.mustChangePassword !== 'boolean') { d.admin.mustChangePassword = false; changed = true; }

  (d.users || []).forEach((u) => {
    if (typeof u.pv !== 'number') { u.pv = 0; changed = true; }
    if (!u.passwordHash) {
      // 老数据迁移：初始密码 = 手机号后 6 位，首次登录强制修改
      u.passwordHash = hashPasswordSync(u.phone.slice(-6));
      u.mustChangePassword = true;
      changed = true;
    }
    if (typeof u.mustChangePassword !== 'boolean') { u.mustChangePassword = false; changed = true; }
  });
  return changed;
}

function loadLocalDb() {
  if (fs.existsSync(DB_FILE)) {
    try {
      const parsed = JSON.parse(fs.readFileSync(DB_FILE, 'utf8'));
      if (parsed && Array.isArray(parsed.users) && Array.isArray(parsed.messages)) {
        if (ensureSchema(parsed)) writeFileAtomic(parsed);
        return parsed;
      }
      console.warn('[warn] 数据结构不完整，重新初始化');
    } catch (err) {
      console.warn('[warn] 数据文件解析失败，重新初始化：' + err.message);
    }
  }
  const fresh = seedDb();
  ensureSchema(fresh);
  writeFileAtomic(fresh);
  return fresh;
}

async function initDb() {
  if (!CLOUD) { db = loadLocalDb(); return; }

  console.log('  正在从云端数据库读取数据…');
  const loaded = await remoteLoad();
  if (loaded && Array.isArray(loaded.users)) {
    db = loaded;
    if (ensureSchema(db)) await remoteSave(snapshot());
    console.log('  云端数据已加载：' + db.users.length + ' 名成员，' + db.messages.length + ' 条消息');
    return;
  }
  db = seedDb();
  ensureSchema(db);
  await remoteSave(snapshot());
  console.log('  云端数据库为空，已写入初始数据');
}

const SURNAMES = ['王', '李', '张', '刘', '陈', '杨', '赵', '黄', '周', '吴', '徐', '孙', '马', '朱', '胡', '郭', '何', '高', '林', '罗', '郑', '梁', '谢', '宋', '唐', '许', '邓', '冯', '韩', '曹'];
const GIVENS = ['伟', '芳', '娜', '敏', '静', '丽', '强', '磊', '洋', '艳', '勇', '军', '杰', '娟', '涛', '明', '超', '秀英', '霞', '平', '刚', '桂英', '建国', '文', '浩', '宇', '晨', '欣', '悦', '博', '凯', '婷', '璐', '楠', '鑫', '雪', '鹏', '斌', '辉', '琳'];
const DEPTS = {
  L1: ['总经办', '战略投资部'],
  L2: ['运营中心', '市场中心', '财务中心', '人力中心', '技术中心', '供应链中心'],
  L3: ['华东运营部', '华南运营部', '北方运营部', '电商部', '大客户部', '售后服务部'],
  L4: ['门店一组', '门店二组', '仓储组', '客服一组', '客服二组', '配送组'],
};

function seedDb() {
  // 线上首次初始化时可用 SEED_DEMO=false 跳过演示成员，从空白开始
  if (process.env.SEED_DEMO === 'false') {
    return {
      levels: LEVELS,
      admin: { name: DEFAULT_ADMIN.name, phone: DEFAULT_ADMIN.phone, passwordHash: hashPasswordSync(DEFAULT_ADMIN.password), mustChangePassword: false },
      users: [],
      messages: [],
    };
  }

  const quota = { L1: 8, L2: 22, L3: 35, L4: 65 };
  const users = [];
  const usedNames = new Set();
  let seq = 0;

  LEVELS.forEach((lv) => {
    for (let i = 0; i < quota[lv.id]; i++) {
      seq += 1;
      let name = '';
      for (let k = 0; k < GIVENS.length; k++) {
        const candidate = SURNAMES[(seq * 3 + k * 7) % SURNAMES.length] + GIVENS[(seq * 5 + k) % GIVENS.length];
        if (!usedNames.has(candidate)) { name = candidate; break; }
      }
      if (!name) name = SURNAMES[seq % SURNAMES.length] + GIVENS[seq % GIVENS.length] + seq;
      usedNames.add(name);

      const depts = DEPTS[lv.id];
      users.push({
        id: 'u' + seq,
        name,
        phone: '138' + String(seq).padStart(8, '0'),
        level: lv.id,
        dept: depts[seq % depts.length],
        createdAt: new Date(Date.now() - (200 - seq) * 3600 * 1000).toISOString(),
      });
    }
  });

  const now = Date.now();
  const messages = [
    {
      id: 'm1',
      title: '2026 年第四季度经营目标与预算调整说明',
      content: '各位负责人：\n\n结合前三季度实际完成情况，第四季度整体营收目标上调 8%，其中华东区域承担主要增量。\n\n1. 各业务线需在 12 月 5 日前提交调整后的季度预算表；\n2. 新增投入优先保障门店扩张与供应链备货；\n3. 审批流程不变，超 50 万支出仍需走集团评审会。\n\n请各单位负责人收到后在系统内确认。',
      levels: ['L1', 'L2'],
      pinned: true,
      createdAt: new Date(now - 2 * 3600 * 1000).toISOString(),
    },
    {
      id: 'm2',
      title: '春节前后排班与值班安排（各级管理者）',
      content: '各位管理者：\n\n春节假期为 2 月 15 日至 2 月 21 日，门店与客服线需安排轮值：\n\n· 每个门店至少保留 2 人在岗；\n· 值班人员按 3 倍工资核算，调休需提前报备；\n· 请于 1 月 10 日前将排班表提交至人力中心。\n\n排班最终确认后统一在系统内公示。',
      levels: ['L1', 'L2', 'L3'],
      pinned: false,
      createdAt: new Date(now - 26 * 3600 * 1000).toISOString(),
    },
    {
      id: 'm3',
      title: '新门店开业筹备进度同步（第 3 期）',
      content: '杭州滨江店、成都高新店筹备进度如下：\n\n· 装修：杭州已完成 85%，成都 72%；\n· 人员：两店已完成招聘 18 人，缺口 6 人；\n· 开业时间暂定 1 月 18 日，如需调整请本周内反馈。\n\n请相关负责人对照清单逐项确认。',
      levels: ['L2', 'L3'],
      pinned: false,
      createdAt: new Date(now - 3 * 24 * 3600 * 1000).toISOString(),
    },
    {
      id: 'm4',
      title: '一线服务话术与服务标准更新（12 月版）',
      content: '为保证服务一致性，12 月起执行新版话术标准：\n\n1. 迎宾统一使用「您好，很高兴为您服务」；\n2. 客户等待超过 3 分钟需主动说明进度；\n3. 售后问题 24 小时内必须首次响应；\n4. 新版培训将于本周三、周四分两批进行，请注意组内通知。\n\n执行中如遇特殊情况，请及时反馈至售后服务部。',
      levels: ['L3', 'L4'],
      pinned: false,
      createdAt: new Date(now - 4 * 24 * 3600 * 1000).toISOString(),
    },
    {
      id: 'm5',
      title: '全员通知：12 月工资发放时间与考勤确认',
      content: '12 月工资将于 12 月 10 日发放，请各位提前完成：\n\n· 考勤异常申诉（12 月 8 日前）；\n· 银行卡信息核对；\n· 报销单据提交（12 月 9 日前）。\n\n逾期未提交的将在次月合并处理。',
      levels: ['L1', 'L2', 'L3', 'L4'],
      pinned: false,
      createdAt: new Date(now - 6 * 24 * 3600 * 1000).toISOString(),
    },
  ];

  return {
    levels: LEVELS,
    admin: { name: DEFAULT_ADMIN.name, phone: DEFAULT_ADMIN.phone, passwordHash: hashPasswordSync(DEFAULT_ADMIN.password), mustChangePassword: false },
    users,
    messages,
  };
}

/* --------------------------------- 登录防护 -------------------------------- */

const failedLogins = new Map();   // ip -> { n, ts }
const revokedTokens = new Map();  // token -> 过期时间

function ipOf(req) {
  return req.socket.remoteAddress || 'unknown';
}

function loginBlocked(ip) {
  const rec = failedLogins.get(ip);
  if (!rec) return false;
  if (Date.now() - rec.ts > LOGIN_WINDOW) { failedLogins.delete(ip); return false; }
  return rec.n >= LOGIN_MAX_FAIL;
}

function recordLoginFail(ip) {
  const rec = failedLogins.get(ip);
  if (!rec || Date.now() - rec.ts > LOGIN_WINDOW) {
    failedLogins.set(ip, { n: 1, ts: Date.now() });
  } else {
    rec.n += 1;
  }
}

setInterval(() => {
  const now = Date.now();
  for (const [ip, rec] of failedLogins) if (now - rec.ts > LOGIN_WINDOW) failedLogins.delete(ip);
  for (const [tk, exp] of revokedTokens) if (exp < now) revokedTokens.delete(tk);
}, 60 * 1000).unref();

function currentToken(req) {
  const raw = req.headers['authorization'] || '';
  return raw.startsWith('Bearer ') ? raw.slice(7).trim() : '';
}

function authOf(req) {
  const token = currentToken(req);
  if (!token || revokedTokens.has(token)) return null;
  const payload = verifyToken(token);
  if (!payload) return null;

  if (payload.role === 'admin') {
    return { role: 'admin', id: 'admin', name: db.admin.name, phone: db.admin.phone, level: null, pv: payload.pv };
  }
  const user = db.users.find((u) => u.id === payload.id);
  if (!user || (user.pv || 0) !== (payload.pv || 0)) return null; // 改密 / 重置后旧令牌失效
  return { role: 'employee', id: user.id, name: user.name, phone: user.phone, level: user.level, dept: user.dept, pv: user.pv || 0 };
}

/* --------------------------------- 响应工具 -------------------------------- */

const SECURITY_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'SAMEORIGIN',
  'Referrer-Policy': 'no-referrer',
  'Content-Security-Policy': "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'; base-uri 'self'; form-action 'self'",
};

function json(res, status, payload) {
  const buf = Buffer.from(JSON.stringify(payload), 'utf8');
  const headers = { ...SECURITY_HEADERS, 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' };
  const accept = String((res.req && res.req.headers['accept-encoding']) || '');
  if (buf.length > 1024 && accept.includes('gzip')) {
    headers['Content-Encoding'] = 'gzip';
    headers['Vary'] = 'Accept-Encoding';
    res.writeHead(status, headers);
    res.end(zlib.gzipSync(buf));
    return;
  }
  res.writeHead(status, headers);
  res.end(buf);
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > 2 * 1024 * 1024) { reject(new Error('请求体过大')); req.destroy(); return; }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (!chunks.length) return resolve({});
      try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8'))); }
      catch { reject(new Error('请求体不是合法 JSON')); }
    });
    req.on('error', reject);
  });
}

const levelMap = new Map(LEVELS.map((l) => [l.id, l]));

function safeUser(u) {
  const lv = levelMap.get(u.level);
  return {
    id: u.id,
    name: u.name,
    phone: u.phone,
    level: u.level,
    levelName: lv ? lv.name : u.level,
    dept: u.dept,
    mustChangePassword: !!u.mustChangePassword,
    createdAt: u.createdAt,
    role: 'employee',
  };
}

function safeAdmin() {
  return {
    id: 'admin',
    name: db.admin.name,
    phone: db.admin.phone,
    level: null,
    levelName: '管理员',
    dept: '',
    mustChangePassword: !!db.admin.mustChangePassword,
    role: 'admin',
  };
}

function mePayload(auth) {
  return auth.role === 'admin' ? safeAdmin() : safeUser(db.users.find((u) => u.id === auth.id));
}

function decorateMessage(m) {
  const names = (m.levels || []).map((id) => (levelMap.get(id) || { name: id }).name);
  const audience = db.users.filter((u) => (m.levels || []).includes(u.level)).length;
  return { ...m, levelNames: names, audience };
}

/* --------------------------------- 接口路由 -------------------------------- */

const routes = [];
const route = (method, pattern, handler) => routes.push({ method, pattern, handler });

/* 健康检查（部署平台的探活地址） */
route('GET', /^\/api\/health$/, async (req, res) => {
  json(res, 200, {
    ok: true,
    storage: CLOUD ? 'supabase' : 'file',
    users: db.users.length,
    messages: db.messages.length,
    time: new Date().toISOString(),
  });
});

/* 登录 */
route('POST', /^\/api\/login$/, async (req, res) => {
  const ip = ipOf(req);
  if (loginBlocked(ip)) {
    return json(res, 429, { error: '登录失败次数过多，请 10 分钟后再试' });
  }

  const body = await readBody(req);
  const phone = String(body.phone || '').replace(/\s/g, '');
  const password = String(body.password || '');
  if (!/^1\d{10}$/.test(phone)) return json(res, 400, { error: '请输入正确的 11 位手机号' });
  if (!password) return json(res, 400, { error: '请输入密码' });

  // 管理员
  if (phone === db.admin.phone) {
    const ok = await verifyPassword(password, db.admin.passwordHash);
    if (!ok) { recordLoginFail(ip); return json(res, 401, { error: '手机号或密码不正确' }); }
    const token = signToken({ role: 'admin', id: 'admin', pv: 0, exp: Date.now() + TOKEN_TTL });
    return json(res, 200, { token, user: safeAdmin(), levels: db.levels });
  }

  const user = db.users.find((u) => u.phone === phone);
  if (!user) { recordLoginFail(ip); return json(res, 401, { error: '手机号或密码不正确' }); }

  const ok = await verifyPassword(password, user.passwordHash);
  if (!ok) {
    recordLoginFail(ip);
    const hint = user.mustChangePassword ? '（初始密码为手机号后 6 位）' : '';
    return json(res, 401, { error: '手机号或密码不正确' + hint });
  }

  failedLogins.delete(ip);
  const token = signToken({ role: 'employee', id: user.id, pv: user.pv || 0, exp: Date.now() + TOKEN_TTL });
  json(res, 200, { token, user: safeUser(user), levels: db.levels });
});

route('POST', /^\/api\/logout$/, async (req, res) => {
  const token = currentToken(req);
  if (token) {
    const payload = verifyToken(token);
    revokedTokens.set(token, payload ? payload.exp : Date.now() + 1000);
  }
  json(res, 200, { ok: true });
});

route('GET', /^\/api\/me$/, async (req, res, ctx) => {
  if (!ctx.auth) return json(res, 401, { error: '未登录或登录已过期' });
  json(res, 200, { user: mePayload(ctx.auth), levels: db.levels });
});

/* 修改密码 */
route('POST', /^\/api\/password$/, async (req, res, ctx) => {
  if (!ctx.auth) return json(res, 401, { error: '未登录或登录已过期' });
  const body = await readBody(req);
  const oldPassword = String(body.oldPassword || '');
  const newPassword = String(body.newPassword || '');

  if (newPassword.length < 6) return json(res, 400, { error: '新密码至少 6 位' });
  if (newPassword.length > 64) return json(res, 400, { error: '新密码过长' });
  if (newPassword === oldPassword) return json(res, 400, { error: '新密码不能与当前密码相同' });

  if (ctx.auth.role === 'admin') {
    const ok = await verifyPassword(oldPassword, db.admin.passwordHash);
    if (!ok) return json(res, 400, { error: '当前密码不正确' });
    db.admin.passwordHash = hashPasswordSync(newPassword);
    db.admin.mustChangePassword = false;
    await persist();
    return json(res, 200, { ok: true, token: signToken({ role: 'admin', id: 'admin', pv: 0, exp: Date.now() + TOKEN_TTL }) });
  }

  const user = db.users.find((u) => u.id === ctx.auth.id);
  if (!user) return json(res, 404, { error: '成员不存在' });
  const ok = await verifyPassword(oldPassword, user.passwordHash);
  if (!ok) return json(res, 400, { error: '当前密码不正确' });

  user.passwordHash = hashPasswordSync(newPassword);
  user.mustChangePassword = false;
  user.pv = (user.pv || 0) + 1; // 旧登录态全部失效
  await persist();
  json(res, 200, {
    ok: true,
    token: signToken({ role: 'employee', id: user.id, pv: user.pv, exp: Date.now() + TOKEN_TTL }),
  });
});

/* 消息：员工只能拿到自己等级的消息，管理员拿到全部 */
route('GET', /^\/api\/messages$/, async (req, res, ctx) => {
  if (!ctx.auth) return json(res, 401, { error: '未登录或登录已过期' });
  let list = db.messages.slice();
  if (ctx.auth.role !== 'admin') {
    list = list.filter((m) => (m.levels || []).includes(ctx.auth.level));
  }
  list.sort((a, b) => {
    if (!!b.pinned !== !!a.pinned) return b.pinned ? 1 : -1;
    return new Date(b.createdAt) - new Date(a.createdAt);
  });
  json(res, 200, { messages: list.map(decorateMessage) });
});

route('POST', /^\/api\/messages$/, async (req, res, ctx) => {
  if (!ctx.auth || ctx.auth.role !== 'admin') return json(res, 403, { error: '只有管理员可以发布消息' });
  const body = await readBody(req);
  const title = String(body.title || '').trim();
  const content = String(body.content || '').trim();
  const levels = Array.isArray(body.levels) ? body.levels.filter((id) => levelMap.has(id)) : [];
  if (!title) return json(res, 400, { error: '请填写消息标题' });
  if (!content) return json(res, 400, { error: '请填写消息正文' });
  if (!levels.length) return json(res, 400, { error: '请至少选择一个可见等级' });

  const msg = {
    id: 'm' + Date.now().toString(36) + crypto.randomBytes(2).toString('hex'),
    title: title.slice(0, 120),
    content,
    levels,
    pinned: !!body.pinned,
    author: ctx.auth.name,
    createdAt: new Date().toISOString(),
  };
  db.messages.push(msg);
  await persist();
  json(res, 201, { message: decorateMessage(msg) });
});

route('PATCH', /^\/api\/messages\/([\w-]+)$/, async (req, res, ctx, id) => {
  if (!ctx.auth || ctx.auth.role !== 'admin') return json(res, 403, { error: '只有管理员可以修改消息' });
  const msg = db.messages.find((m) => m.id === id);
  if (!msg) return json(res, 404, { error: '消息不存在' });
  const body = await readBody(req);
  if (typeof body.pinned === 'boolean') msg.pinned = body.pinned;
  if (typeof body.title === 'string' && body.title.trim()) msg.title = body.title.trim().slice(0, 120);
  if (typeof body.content === 'string' && body.content.trim()) msg.content = body.content.trim();
  if (Array.isArray(body.levels)) {
    const levels = body.levels.filter((x) => levelMap.has(x));
    if (levels.length) msg.levels = levels;
  }
  await persist();
  json(res, 200, { message: decorateMessage(msg) });
});

route('DELETE', /^\/api\/messages\/([\w-]+)$/, async (req, res, ctx, id) => {
  if (!ctx.auth || ctx.auth.role !== 'admin') return json(res, 403, { error: '只有管理员可以删除消息' });
  const idx = db.messages.findIndex((m) => m.id === id);
  if (idx === -1) return json(res, 404, { error: '消息不存在' });
  db.messages.splice(idx, 1);
  await persist();
  json(res, 200, { ok: true });
});

/* 人员管理 */
route('GET', /^\/api\/users$/, async (req, res, ctx) => {
  if (!ctx.auth || ctx.auth.role !== 'admin') return json(res, 403, { error: '无权限' });
  const counts = {};
  db.levels.forEach((l) => (counts[l.id] = 0));
  db.users.forEach((u) => { counts[u.level] = (counts[u.level] || 0) + 1; });
  json(res, 200, {
    users: db.users.map(safeUser),
    levels: db.levels,
    counts,
    total: db.users.length,
    pendingPassword: db.users.filter((u) => u.mustChangePassword).length,
    messageCount: db.messages.length,
  });
});

route('POST', /^\/api\/users$/, async (req, res, ctx) => {
  if (!ctx.auth || ctx.auth.role !== 'admin') return json(res, 403, { error: '无权限' });
  const body = await readBody(req);
  const name = String(body.name || '').trim();
  const phone = String(body.phone || '').replace(/\s/g, '');
  const level = String(body.level || '');
  const dept = String(body.dept || '').trim();
  if (!name) return json(res, 400, { error: '请填写姓名' });
  if (!/^1\d{10}$/.test(phone)) return json(res, 400, { error: '请输入正确的 11 位手机号' });
  if (!levelMap.has(level)) return json(res, 400, { error: '请选择等级' });
  if (db.users.some((u) => u.phone === phone) || phone === db.admin.phone) {
    return json(res, 409, { error: '该手机号已存在' });
  }
  const user = {
    id: 'u' + Date.now().toString(36) + crypto.randomBytes(2).toString('hex'),
    name: name.slice(0, 20),
    phone,
    level,
    dept: dept.slice(0, 30) || '未分组',
    passwordHash: hashPasswordSync(phone.slice(-6)),
    pv: 0,
    mustChangePassword: true,
    createdAt: new Date().toISOString(),
  };
  db.users.push(user);
  await persist();
  json(res, 201, { user: safeUser(user) });
});

/* 批量导入：每行「姓名,手机号,等级,部门」 */
route('POST', /^\/api\/users\/bulk$/, async (req, res, ctx) => {
  if (!ctx.auth || ctx.auth.role !== 'admin') return json(res, 403, { error: '无权限' });
  const body = await readBody(req);
  const raw = String(body.text || '');
  const lines = raw.split(/\r?\n/).map((l) => l.trim()).filter((l) => l && !l.startsWith('#'));
  if (!lines.length) return json(res, 400, { error: '请粘贴成员数据' });
  if (lines.length > 1000) return json(res, 400, { error: '单次最多导入 1000 人' });

  const levelAlias = new Map();
  db.levels.forEach((l) => {
    levelAlias.set(l.id.toLowerCase(), l.id);
    levelAlias.set(l.name, l.id);
    levelAlias.set(l.name.replace('层', ''), l.id);
  });
  levelAlias.set('1', 'L1'); levelAlias.set('2', 'L2'); levelAlias.set('3', 'L3'); levelAlias.set('4', 'L4');

  const created = [];
  const failed = [];
  const seen = new Set(db.users.map((u) => u.phone));

  lines.forEach((line, i) => {
    const cols = line.split(/[,，\t|]/).map((c) => c.trim());
    const [name, phone, levelRaw, dept] = cols;
    const lineNo = i + 1;
    if (!name || !phone) { failed.push({ line: lineNo, text: line, reason: '缺少姓名或手机号' }); return; }
    if (!/^1\d{10}$/.test(phone)) { failed.push({ line: lineNo, text: line, reason: '手机号格式不正确' }); return; }
    if (seen.has(phone) || phone === db.admin.phone) { failed.push({ line: lineNo, text: line, reason: '手机号已存在' }); return; }
    const level = levelAlias.get(String(levelRaw || '').toLowerCase()) || levelAlias.get(String(levelRaw || ''));
    if (!level) { failed.push({ line: lineNo, text: line, reason: '等级无法识别（可用 L1~L4 或 决策层/管理层/主管层/执行层）' }); return; }

    const user = {
      id: 'u' + Date.now().toString(36) + crypto.randomBytes(3).toString('hex'),
      name: name.slice(0, 20),
      phone,
      level,
      dept: (dept || '未分组').slice(0, 30),
      passwordHash: hashPasswordSync(phone.slice(-6)),
      pv: 0,
      mustChangePassword: true,
      createdAt: new Date().toISOString(),
    };
    db.users.push(user);
    seen.add(phone);
    created.push(safeUser(user));
  });

  if (created.length) await persist();
  json(res, 200, { created: created.length, failed });
});

/* 重置为初始密码（手机号后 6 位） */
route('POST', /^\/api\/users\/([\w-]+)\/reset$/, async (req, res, ctx, id) => {
  if (!ctx.auth || ctx.auth.role !== 'admin') return json(res, 403, { error: '无权限' });
  const user = db.users.find((u) => u.id === id);
  if (!user) return json(res, 404, { error: '成员不存在' });
  user.passwordHash = hashPasswordSync(user.phone.slice(-6));
  user.mustChangePassword = true;
  user.pv = (user.pv || 0) + 1;
  await persist();
  json(res, 200, { user: safeUser(user), initialPassword: user.phone.slice(-6) });
});

route('PUT', /^\/api\/users\/([\w-]+)$/, async (req, res, ctx, id) => {
  if (!ctx.auth || ctx.auth.role !== 'admin') return json(res, 403, { error: '无权限' });
  const user = db.users.find((u) => u.id === id);
  if (!user) return json(res, 404, { error: '成员不存在' });
  const body = await readBody(req);
  if (body.name && String(body.name).trim()) user.name = String(body.name).trim().slice(0, 20);
  if (body.dept !== undefined) user.dept = String(body.dept).trim().slice(0, 30) || '未分组';
  if (body.level && levelMap.has(body.level)) user.level = body.level;
  if (body.phone) {
    const phone = String(body.phone).replace(/\s/g, '');
    if (!/^1\d{10}$/.test(phone)) return json(res, 400, { error: '手机号格式不正确' });
    if (db.users.some((u) => u.phone === phone && u.id !== id)) return json(res, 409, { error: '该手机号已被占用' });
    user.phone = phone;
  }
  await persist();
  json(res, 200, { user: safeUser(user) });
});

route('DELETE', /^\/api\/users\/([\w-]+)$/, async (req, res, ctx, id) => {
  if (!ctx.auth || ctx.auth.role !== 'admin') return json(res, 403, { error: '无权限' });
  const idx = db.users.findIndex((u) => u.id === id);
  if (idx === -1) return json(res, 404, { error: '成员不存在' });
  db.users.splice(idx, 1);
  await persist();
  json(res, 200, { ok: true });
});

/* --------------------------------- 静态资源 -------------------------------- */

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.ico': 'image/x-icon',
  '.png': 'image/png',
  '.woff2': 'font/woff2',
};
const COMPRESSIBLE = new Set(['.html', '.css', '.js', '.json', '.svg']);

function serveStatic(req, res, pathname) {
  let rel = decodeURIComponent(pathname);
  if (rel === '/' || rel === '') rel = '/index.html';
  const filePath = path.join(PUBLIC_DIR, path.normalize(rel).replace(/^([/\\])+/, ''));
  if (!filePath.startsWith(PUBLIC_DIR)) { res.writeHead(403); res.end('Forbidden'); return; }

  fs.stat(filePath, (err, stat) => {
    if (err || !stat.isFile()) {
      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('页面未找到');
      return;
    }
    const ext = path.extname(filePath).toLowerCase();
    const etag = 'W/"' + stat.size.toString(16) + '-' + Math.floor(stat.mtimeMs).toString(16) + '"';
    const headers = { ...SECURITY_HEADERS, 'Content-Type': MIME[ext] || 'application/octet-stream' };

    if (req.headers['if-none-match'] === etag) {
      res.writeHead(304, { ...headers, ETag: etag, 'Cache-Control': 'no-cache' });
      res.end();
      return;
    }

    fs.readFile(filePath, (readErr, data) => {
      if (readErr) {
        res.writeHead(500, { 'Content-Type': 'text/plain; charset=utf-8' });
        res.end('读取文件失败');
        return;
      }
      const accept = String(req.headers['accept-encoding'] || '');
      if (COMPRESSIBLE.has(ext) && data.length > 1024 && accept.includes('gzip')) {
        res.writeHead(200, { ...headers, 'Content-Encoding': 'gzip', Vary: 'Accept-Encoding', ETag: etag, 'Cache-Control': 'no-cache' });
        res.end(zlib.gzipSync(data));
        return;
      }
      res.writeHead(200, { ...headers, ETag: etag, 'Cache-Control': 'no-cache' });
      res.end(data);
    });
  });
}

/* ---------------------------------- 服务启动 -------------------------------- */

const server = http.createServer(async (req, res) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');

  const url = new URL(req.url, 'http://localhost');
  const pathname = url.pathname;

  if (!pathname.startsWith('/api/')) return serveStatic(req, res, pathname);

  let matched = null;
  for (const r of routes) {
    if (r.method !== req.method) continue;
    const m = pathname.match(r.pattern);
    if (m) { matched = { route: r, params: m.slice(1) }; break; }
  }
  if (!matched) return json(res, 404, { error: '接口不存在' });

  try {
    await matched.route.handler(req, res, { auth: authOf(req), query: url.searchParams }, ...matched.params);
  } catch (err) {
    console.error('[error]', pathname, err);
    if (!res.writableEnded) json(res, 500, { error: err.message || '服务器内部错误' });
  }
});

server.requestTimeout = 30 * 1000;
server.headersTimeout = 20 * 1000;

server.on('error', (err) => {
  if (err.code === 'EADDRINUSE') {
    console.error('\n  端口 ' + PORT + ' 已被占用，请先关闭占用程序，或用 PORT=3001 换个端口启动\n');
  } else {
    console.error(err);
  }
  process.exit(1);
});

function lanAddresses() {
  const out = [];
  const nets = os.networkInterfaces();
  Object.keys(nets).forEach((name) => {
    (nets[name] || []).forEach((net) => {
      if (net.family === 'IPv4' && !net.internal) out.push(net.address);
    });
  });
  return out;
}

function printBanner() {
  const ips = lanAddresses();
  const pending = db.users.filter((u) => u.mustChangePassword).length;
  const pwdHint = process.env.ADMIN_PASSWORD ? '（密码取自环境变量 ADMIN_PASSWORD）' : ' / ' + DEFAULT_ADMIN.password;
  console.log('');
  console.log('  ══════════════════════════════════════════════════');
  console.log('   内部消息平台已启动' + (CLOUD ? '（云端存储模式）' : '（本地文件模式）'));
  console.log('  ══════════════════════════════════════════════════');
  console.log('   本机访问   http://localhost:' + PORT);
  if (!CLOUD) ips.forEach((ip) => console.log('   局域网访问 http://' + ip + ':' + PORT));
  console.log('   管理员     ' + db.admin.phone + pwdHint);
  console.log('   成员初始密码 = 手机号后 6 位，登录后强制修改');
  console.log('   成员 ' + db.users.length + ' 人（待改密 ' + pending + ' 人） / 消息 ' + db.messages.length + ' 条');
  console.log('  ══════════════════════════════════════════════════');
  console.log('');
}

(async () => {
  try {
    await initDb();
  } catch (err) {
    console.error('\n  启动失败：' + err.message);
    if (CLOUD) {
      console.error('  请检查：1) SUPABASE_URL 是否为 https://xxx.supabase.co');
      console.error('          2) SUPABASE_KEY 是否为 service_role 密钥');
      console.error('          3) 是否已在 Supabase 建好 app_state 表（见部署说明）\n');
    }
    process.exit(1);
  }

  server.listen(PORT, HOST, printBanner);
})();

process.on('SIGINT', () => {
  console.log('\n服务已停止');
  process.exit(0);
});

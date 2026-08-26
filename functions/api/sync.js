/**
 * 双端同步 · Cloudflare Pages Functions + KV 版
 * 路由：/functions/api/sync.js  →  https://你的域名/api/sync
 *
 * 与旧 EdgeOne 版接口完全一致：前端一个字都不用改，直接对换即可。
 *
 * ── 部署前在控制台做一件事 ──
 *   Cloudflare Pages 项目 → 设置 → 函数 → KV 命名空间绑定 →
 *   新增一个绑定，变量名填 `DASH_KV`（改了名字就同步改本文件顶部 KV 常量），
 *   选一个 KV 命名空间（没有就新建一个）。不绑定的话函数会返回 500 提示。
 *
 * ── 一致性说明 ──
 *   Cloudflare KV 是最终一致（全球同步最长约 60 秒）。同一用户两台设备之间，
 *   刚在一台改的，另一台最多等一分钟才看得到——这是平台特性，不是 bug。
 *   前端有「立即同步」按钮可主动拉取。
 */

const KV = 'DASH_KV';   // 与 Cloudflare Pages 控制台里 KV 绑定的变量名保持一致

const MAX_FAIL = 5;
const LOCK_MS = 5 * 60 * 1000;
const MAX_BYTES = 700 * 1024;    // 受限于请求体 1MB，不是受限于 KV

function json(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      'access-control-allow-origin': '*',
      'access-control-allow-methods': 'POST, OPTIONS',
      'access-control-allow-headers': 'content-type'
    }
  });
}

/* 一律用 KV 字符串存取，自己 JSON 编解码 */
async function kvGet(kv, k) {
  const v = await kv.get(k);
  if (v === null) return null;
  try { return JSON.parse(v); } catch { return null; }
}
async function kvSet(kv, k, obj) {
  await kv.put(k, JSON.stringify(obj));
}

/* key 里不放明文用户名——控制台能只读浏览 KV，hash 一下别人就看不出谁是谁 */
async function hex(s) {
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s));
  return Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2, '0')).join('');
}

function randSalt() {
  const a = new Uint8Array(16);
  crypto.getRandomValues(a);
  return Array.from(a).map(b => b.toString(16).padStart(2, '0')).join('');
}

/** 与前端 Store.mergeList 同一套规则：按 id 取修改时间更新的那条 */
function mergeList(a, b) {
  const m = new Map();
  for (const it of [...(a || []), ...(b || [])]) {
    if (!it || !it.id) continue;
    const prev = m.get(it.id);
    if (!prev || (it._u || 0) > (prev._u || 0)) m.set(it.id, it);
  }
  return Array.from(m.values());
}

/** 服务端合并，消除「两端同时 push」的竞态。数组逐条合并，单值保留已有 */
function mergeAll(server, client) {
  const out = Object.assign({}, server || {});
  for (const [k, cv] of Object.entries(client || {})) {
    if (k.startsWith('_')) continue;
    const sv = out[k];
    if (Array.isArray(cv)) out[k] = mergeList(Array.isArray(sv) ? sv : [], cv);
    else if (sv === undefined || sv === null) out[k] = cv;
  }
  return out;
}

export async function onRequestPost(context) {
  const { request, env } = context;
  const kv = env[KV];
  if (!kv) return json({ error: 'KV 未绑定：请在 Pages 控制台绑定变量名 DASH_KV 的 KV 命名空间' }, 500);

  let body;
  try { body = await request.json(); }
  catch { return json({ error: '请求格式不对' }, 400); }

  const user = String(body.user || '').trim().toLowerCase();
  const pass = String(body.pass || '');
  const action = String(body.action || 'pull');

  if (user.length < 3 || user.length > 32) return json({ error: '用户名需要 3-32 个字符' }, 400);
  if (pass.length < 8) return json({ error: '密码至少 8 位' }, 400);

  const uid = await hex('u|' + user);
  const kAuth = `auth/${uid}`;
  const kData = `data/${uid}`;
  const kRate = `rate/${uid}`;

  const get = k => kvGet(kv, k);

  // ── 限流：连续失败太多次就锁一段时间 ──
  const rate = (await get(kRate)) || { n: 0, until: 0 };
  const now = Date.now();
  if (rate.until && now < rate.until) {
    const mins = Math.ceil((rate.until - now) / 60000);
    return json({ error: `密码错误次数过多，请 ${mins} 分钟后再试` }, 429);
  }

  const auth = await get(kAuth);

  // ── 首次使用：把这个用户名注册下来 ──
  if (!auth) {
    if (action !== 'register' && action !== 'push') {
      return json({ error: 'NO_ACCOUNT' }, 404);
    }
    const salt = randSalt();
    await kvSet(kv, kAuth, { salt, hash: await hex(pass + '|' + salt), createdAt: now });
    await kvSet(kv, kData, body.data || {});
    return json({ ok: true, created: true, data: body.data || {} });
  }

  // ── 验密码 ──
  const h = await hex(pass + '|' + auth.salt);
  if (h !== auth.hash) {
    const n = (rate.n || 0) + 1;
    await kvSet(kv, kRate, { n, until: n >= MAX_FAIL ? now + LOCK_MS : 0 });
    const left = MAX_FAIL - n;
    return json({ error: left > 0 ? `密码不对，还能试 ${left} 次` : '密码错误次数过多，已锁定 5 分钟' }, 401);
  }
  if (rate.n) await kvSet(kv, kRate, { n: 0, until: 0 });   // 验证通过就清零

  // ── 改密码：只换验证信息，数据一动不动 ──
  if (action === 'chpass') {
    const np = String(body.newPass || '');
    if (np.length < 8) return json({ error: '新密码至少 8 位' }, 400);
    const salt = randSalt();
    await kvSet(kv, kAuth, {
      salt, hash: await hex(np + '|' + salt), createdAt: auth.createdAt, changedAt: now
    });
    return json({ ok: true, changed: true });
  }

  // ── 拉 ──
  if (action === 'pull') {
    return json({ ok: true, data: (await get(kData)) || {} });
  }

  // ── 推：服务端合并后写回，并把合并结果返给客户端 ──
  if (action === 'push') {
    const raw = JSON.stringify(body.data || {});
    if (raw.length > MAX_BYTES) {
      return json({ error: '数据太大了（超过 700KB）。图片类内容不要参与同步' }, 413);
    }
    const merged = mergeAll((await get(kData)) || {}, body.data || {});
    await kvSet(kv, kData, merged);
    return json({ ok: true, data: merged });
  }

  return json({ error: '未知操作' }, 400);
}

/** 浏览器预检 */
export function onRequestOptions() {
  return new Response(null, {
    status: 204,
    headers: {
      'access-control-allow-methods': 'POST, OPTIONS',
      'access-control-allow-headers': 'content-type',
      'access-control-allow-origin': '*'
    }
  });
}

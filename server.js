import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import express from 'express';
import { waitUntil } from '@vercel/functions';
import { createClient } from '@libsql/client';
import { S3Client, PutObjectCommand } from '@aws-sdk/client-s3';

try { process.loadEnvFile(); } catch (e) { if (e.code !== 'ENOENT') throw e; }
const env = process.env;
for (const k of ['TURSO_DATABASE_URL', 'API_SECRET_KEY', 'WEBHOOK_SECRET', 'SPEEDCASH_OAUTH_CLIENT_ID', 'SPEEDCASH_OAUTH_CLIENT_SECRET', 'SPEEDCASH_QRIS_AES_KEY'])
  if (!env[k]) throw new Error(`Environment variable ${k} wajib diisi`);
if (env.API_SECRET_KEY.length < 32) throw new Error('API_SECRET_KEY minimal 32 karakter');

const BASE_URL = 'https://sc-mathilda.bmsecure.id/';
const BASE_MESSAGE = Object.freeze({ version_code: 435, version_name: '3.9.1', via: 'SC_MERCHANT', appid: 'SPEEDCASH', app_id: 'SPEEDCASH' });
const DEVICE = { build_brand: 'google', build_cpu_abis: ['arm64-v8a', 'armeabi-v7a'], build_model: 'Pixel 7' };
const MIN = Number(env.MIN_AMOUNT || 1000), MAX = Number(env.MAX_AMOUNT || 10000000);
const TTL = Number(env.PAYMENT_TTL_MINUTES || 10) * 60000;
const db = createClient({ url: env.TURSO_DATABASE_URL, authToken: env.TURSO_AUTH_TOKEN });
const run = (sql, args = []) => db.execute({ sql, args });
const one = async (sql, args) => (await run(sql, args)).rows[0];
const iso = (ms = Date.now()) => new Date(ms).toISOString();
const log = (event, data = {}) => console.log(JSON.stringify({ at: iso(), event, ...data }));

class AppError extends Error {
  constructor(status, code, message) { super(message); Object.assign(this, { status, code }); }
}
const fail = (status, code, message) => { throw new AppError(status, code, message); };

// ---------- Keamanan ----------
const sha = (v) => crypto.createHash('sha256').update(v).digest();
const same = (a, b) => crypto.timingSafeEqual(sha(String(a)), sha(String(b)));
const KEY = sha(`token:${env.API_SECRET_KEY}`);
function seal(text) {
  const iv = crypto.randomBytes(12), c = crypto.createCipheriv('aes-256-gcm', KEY, iv);
  const data = Buffer.concat([c.update(text, 'utf8'), c.final()]);
  return [iv, data, c.getAuthTag()].map((b) => b.toString('base64')).join('.');
}
function unseal(value) {
  const [iv, data, tag] = value.split('.').map((s) => Buffer.from(s, 'base64'));
  const d = crypto.createDecipheriv('aes-256-gcm', KEY, iv);
  d.setAuthTag(tag);
  return Buffer.concat([d.update(data), d.final()]).toString('utf8');
}

// ---------- Speedcash (mekanisme dari speedcash.mjs) ----------
// Satu-satunya jalur HTTP ke provider. path selalu konstanta dari kode ini.
async function providerFetch(path, init, useProxy) {
  const target = BASE_URL + path;
  const opts = { ...init, redirect: 'error', signal: AbortSignal.timeout(20000) };
  if (!useProxy) return fetch(target, opts);
  if (!env.PROXY_URL || !env.PROXY_KEY) fail(503, 'PROXY_NOT_CONFIGURED', 'Proxy belum dikonfigurasi');
  return fetch(env.PROXY_URL, { ...opts, headers: { ...init.headers, 'X-Proxy-Key': env.PROXY_KEY, 'X-Proxy-Target-Url': target } });
}
async function call(path, init, useProxy) {
  const res = await providerFetch(path, init, useProxy);
  const text = await res.text();
  let body;
  try { body = JSON.parse(text); } catch { body = null; }
  if (!res.ok || !body) {
    const e = new AppError(502, 'PROVIDER_ERROR', String(body?.rd ?? body?.message ?? `HTTP ${res.status}`).slice(0, 200));
    e.providerStatus = res.status;
    throw e;
  }
  return body;
}
const postJson = (path, token, data, proxy) =>
  call(path, { method: 'POST', headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' }, body: JSON.stringify(data) }, proxy);

async function oauth(proxy) {
  const basic = Buffer.from(`${env.SPEEDCASH_OAUTH_CLIENT_ID}:${env.SPEEDCASH_OAUTH_CLIENT_SECRET}`).toString('base64');
  const r = await call('v4/oauth/token', { method: 'POST', headers: { Authorization: `Basic ${basic}`, 'Content-Type': 'application/x-www-form-urlencoded;charset=UTF-8' }, body: 'grant_type=client_credentials' }, proxy);
  return r.access_token || fail(502, 'OAUTH_FAILED', 'OAuth token tidak tersedia');
}
const checkUser = async (phone, uuid, proxy) =>
  postJson('v4/auth/check_user', await oauth(proxy), { phone, via: BASE_MESSAGE.via, uuid, location: '5.1', is_support_cabang: true, ...BASE_MESSAGE }, proxy);
const requestOtp = async (phone, uuid, proxy) =>
  postJson('v4/otp/generate', await oauth(proxy), { state: 'login', location: '5.1', uuid, phone, type: 'wa', ...BASE_MESSAGE }, proxy);

async function loginWithOtp(phone, code, uuid, proxy) {
  const token = await oauth(proxy);
  const common = { state: 'login', location: '5.1', uuid, phone, type: 'wa' };
  const valid = await postJson('v4/otp/validate', token, { ...common, token: code, ...BASE_MESSAGE }, proxy);
  if (valid.rc !== '00') fail(400, 'OTP_INVALID', valid.rd ?? 'Validasi OTP gagal');
  const login = await postJson('v4/auth/login', token, { ...BASE_MESSAGE, notelp_pemilik: phone, token: code, ...common, clientDeviceSpec: DEVICE }, proxy);
  if (login.rc !== '00' || !login.access_token) fail(401, 'LOGIN_FAILED', login.rd ?? 'Login gagal');
  return login;
}

function encryptQrisBody(data) {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', Buffer.from(env.SPEEDCASH_QRIS_AES_KEY, 'base64'), iv);
  const content = Buffer.concat([c.update(JSON.stringify(data), 'utf8'), c.final()]);
  // "undifined" memang bagian dari format asli
  return `${content.toString('base64')} ${iv.toString('hex')} ${c.getAuthTag().toString('hex')} undifined`;
}
const qrPath = (t) => `v4/qr/generate?id_outlet=${encodeURIComponent(t.id_outlet)}&bill_number=${encodeURIComponent(t.bill_number)}&nominal=${encodeURIComponent(t.amount)}&tipe_frame=basic`;

async function createQris(token, t, proxy) {
  const data = { id_outlet: Number(t.id_outlet), description: t.description, nominal: Number(t.amount), terminal_id: '', type: 'dynamic', bill_number: Number(t.bill_number) };
  const r = await call('v4/qr/history', { method: 'POST', headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'text/plain', Accept: 'application/json' }, body: encryptQrisBody(data) }, proxy);
  if (r.rc !== '00') fail(502, 'QRIS_FAILED', r.rd ?? 'Gagal membuat QRIS');
  return r;
}
async function getQrisImage(token, t, proxy) {
  const res = await providerFetch(qrPath(t), { method: 'GET', headers: { Authorization: `Bearer ${token}` } }, proxy);
  const type = res.headers.get('content-type') ?? '';
  if (!res.ok || !type.startsWith('image/')) fail(502, 'QR_IMAGE_UNAVAILABLE', 'Gambar QRIS tidak tersedia');
  const buf = Buffer.from(await res.arrayBuffer());
  if (!buf.length) fail(502, 'QR_IMAGE_UNAVAILABLE', 'Gambar QRIS kosong');
  return `data:${type};base64,${buf.toString('base64')}`;
}
const wib = (ms) => new Date(ms + 7 * 3600000).toISOString().slice(0, 19).replace('T', ' ');
function getMutations(token, idOutlet, since, proxy) {
  const q = [`start_date=${encodeURIComponent(wib(since))}`, `end_date=${encodeURIComponent(wib(Date.now()))}`, `id_outlet=${encodeURIComponent(idOutlet)}`, 'tipe_transaksi=', 'with_time=true'].join('&');
  return call(`v4/report/mutasi?${q}`, { method: 'GET', headers: { Authorization: `Bearer ${token}`, Accept: 'application/json' } }, proxy);
}

// ---------- Cloudflare R2 (opsional) ----------
const r2Url = (env.R2_PUBLIC_URL || '').replace(/\/+$/, '');
const r2 = r2Url && env.R2_ACCOUNT_ID && env.R2_ACCESS_KEY_ID && env.R2_SECRET_ACCESS_KEY && env.R2_BUCKET
  ? new S3Client({ region: 'auto', endpoint: `https://${env.R2_ACCOUNT_ID}.r2.cloudflarestorage.com`,
      credentials: { accessKeyId: env.R2_ACCESS_KEY_ID, secretAccessKey: env.R2_SECRET_ACCESS_KEY } })
  : null;
// Berhasil: kembalikan link R2. Gagal atau R2 tidak diisi: kembalikan base64.
async function publishQr(t, image) {
  const fallback = { qr_image_url: t.qr_image_url, qr_image_data: image };
  if (!r2 || !image) return fallback;
  const [, type, base64] = image.match(/^data:([^;,]+)[^,]*;base64,(.*)$/) ?? [];
  if (!base64) return fallback;
  const key = `qris/${t.transaction_id}.${type === 'image/jpeg' ? 'jpg' : 'png'}`;
  try {
    await r2.send(new PutObjectCommand({ Bucket: env.R2_BUCKET, Key: key, Body: Buffer.from(base64, 'base64'), ContentType: type }),
      { abortSignal: AbortSignal.timeout(15000) });
    const url = `${r2Url}/${key}`;
    await run('UPDATE transactions SET qr_image_url=?, updated_at=? WHERE transaction_id=?', [url, iso(), t.transaction_id]);
    return { qr_image_url: url, qr_image_data: image };
  } catch (e) {
    log('r2.upload_failed', { id: t.transaction_id, name: e.name });
    return fallback;
  }
}

// ---------- Sesi ----------
function outletId(m) {
  for (const k of ['id_outlet', 'outlet_id', 'idOutlet', 'outletId']) if (m?.[k]) return String(m[k]).trim();
  for (const k of ['outlets', 'list_outlet', 'data_outlet', 'cabang'])
    for (const i of Array.isArray(m?.[k]) ? m[k] : []) { const v = i?.id_outlet ?? i?.outlet_id ?? i?.id; if (v) return String(v).trim(); }
  return env.SPEEDCASH_ID_OUTLET || null;
}
async function session(idOutlet) {
  const row = await one(`SELECT * FROM speedcash_sessions WHERE login_status='ACTIVE' AND (expires_at IS NULL OR expires_at>?)
    ${idOutlet ? 'AND id_outlet=?' : ''} ORDER BY updated_at DESC LIMIT 1`, idOutlet ? [iso(), idOutlet] : [iso()]);
  if (!row) fail(503, 'SESSION_REQUIRED', 'Sesi Speedcash tidak tersedia, lakukan login OTP');
  return { ...row, token: unseal(row.access_token) };
}
async function withSession(s, fn) {
  try { return await fn(); } catch (e) {
    if (e.providerStatus === 401) await run(`UPDATE speedcash_sessions SET login_status='INVALID', updated_at=? WHERE id=?`, [iso(), s.id]);
    throw e;
  }
}

// ---------- Verifikasi mutasi ----------
function money(v) {
  const s = String(v ?? '').trim();
  return /^\d+(\.0{1,2})?$/.test(s) ? Number(s) : NaN;
}
// Mutasi Speedcash tidak memuat bill number: cocokkan arah, produk, nominal, dan waktu (WIB)
const mutationTime = (m) => Date.parse(`${String(m.mutation_date).replace(' ', 'T')}+07:00`);
function isPayment(m, t) {
  const at = mutationTime(m);
  return Boolean(m.mutation_id) && m.tipe_transaksi === 'IN' && m.product_id === 'QRISPAY'
    && money(m.credit) === Number(t.amount) && !(money(m.debit) > 0)
    && at >= Date.parse(t.created_at) && at <= Date.parse(t.expired_at);
}

const busy = new Map();
function check(id, proxy) {
  if (!busy.has(id)) busy.set(id, doCheck(id, proxy).finally(() => busy.delete(id)));
  return busy.get(id);
}
async function doCheck(id, proxy) {
  const t = await one('SELECT * FROM transactions WHERE transaction_id=?', [id]);
  if (t.status !== 'PENDING') return;
  await run('UPDATE transactions SET last_checked_at=? WHERE transaction_id=?', [iso(), id]);
  const expired = Date.parse(t.expired_at) <= Date.now();
  const s = await session(t.id_outlet);
  const r = await withSession(s, () => getMutations(s.token, t.id_outlet, Date.parse(t.created_at) - 300000, proxy ?? !!t.use_proxy));
  if (r.rc !== '00' && r.rc !== '05') fail(502, 'MUTATION_FAILED', r.rd ?? 'Gagal mengambil mutasi');
  if (r.rc === '00' && !Array.isArray(r.data)) fail(502, 'MUTATION_FORMAT', 'Format mutasi tidak dikenali');
  for (const m of r.rc === '00' ? r.data : []) {
    if (!m || !isPayment(m, t)) continue;
    try {
      const now = iso();
      const u = await run(`UPDATE transactions SET status='SUCCESS', mutation_id=?, mutation_data=?, paid_at=?, updated_at=?,
        webhook_status='PENDING', webhook_next_at=? WHERE transaction_id=? AND status='PENDING'
        AND NOT EXISTS (SELECT 1 FROM transactions o WHERE o.status='PENDING' AND o.transaction_id<>? AND o.id_outlet=? AND o.amount=?)`,
        [String(m.mutation_id), JSON.stringify(m), new Date(mutationTime(m)).toISOString(), now, now, id, id, t.id_outlet, t.amount]);
      if (u.rowsAffected) { log('payment.success', { id }); waitUntil(deliver(id).catch((e) => log('webhook.error', { error: e.message }))); return; }
    } catch (e) { if (!/UNIQUE/i.test(e.message)) throw e; }
  }
  if (expired) await run(`UPDATE transactions SET status='EXPIRED', updated_at=? WHERE transaction_id=? AND status='PENDING'`, [iso(), id]);
}

// ---------- Webhook (anti-SSRF, IP dikunci) ----------
const blocked = new net.BlockList();
for (const [a, p] of [['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16], ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15], ['224.0.0.0', 3]]) blocked.addSubnet(a, p);
async function safeTarget(value) {
  let url;
  try { url = new URL(value); } catch { fail(400, 'INVALID_WEBHOOK', 'webhook_url tidak valid'); }
  if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password) fail(400, 'INVALID_WEBHOOK', 'webhook_url harus HTTP/HTTPS tanpa kredensial');
  const list = await dns.lookup(url.hostname.replace(/^\[|\]$/g, ''), { all: true }).catch(() => []);
  const bad = ({ address, family }) => family === 4 ? blocked.check(address) : !/^[23]/.test(address) || /^(2002|2001:db8)/i.test(address);
  if (!list.length || list.some(bad)) fail(400, 'INVALID_WEBHOOK', 'Host webhook tidak diizinkan');
  return { url, ...list[0] };
}
async function post(value, body, headers) {
  const { url, address, family } = await safeTarget(value);
  return new Promise((resolve, reject) => {
    const req = (url.protocol === 'https:' ? https : http).request(url, {
      method: 'POST', headers, agent: false, signal: AbortSignal.timeout(10000),
      lookup: (_h, o, cb) => (o.all ? cb(null, [{ address, family }]) : cb(null, address, family))
    }, (res) => {
      let text = '';
      const done = () => resolve({ status: res.statusCode, text });
      res.on('data', (c) => { text += c; if (text.length > 4000) { done(); res.destroy(); } });
      res.on('end', done).on('error', reject);
    });
    req.on('error', reject).end(body);
  });
}
async function deliver(id) {
  // Klaim atomik agar satu percobaan tidak dikirim ganda
  const claim = await run(`UPDATE transactions SET webhook_attempts=webhook_attempts+1, webhook_next_at=?
    WHERE transaction_id=? AND status='SUCCESS' AND webhook_status='PENDING' AND webhook_next_at<=?`, [iso(Date.now() + 60000), id, iso()]);
  if (!claim.rowsAffected) return;
  const t = await one('SELECT * FROM transactions WHERE transaction_id=?', [id]);
  const body = JSON.stringify({ event: 'payment.success', transaction_id: id, bill_number: t.bill_number, amount: Number(t.amount), status: 'SUCCESS', paid_at: t.paid_at });
  const ts = String(Math.floor(Date.now() / 1000));
  let res;
  try {
    res = await post(t.webhook_url, body, {
      'Content-Type': 'application/json', 'X-Webhook-Timestamp': ts, 'X-Idempotency-Key': id,
      'X-Webhook-Signature': `sha256=${crypto.createHmac('sha256', env.WEBHOOK_SECRET).update(`${ts}.${body}`).digest('hex')}`
    });
  } catch (e) { res = { status: null, text: e.message }; }
  const n = Number(t.webhook_attempts), ok = res.status >= 200 && res.status < 300;
  const state = ok ? 'DELIVERED' : n >= 8 ? 'FAILED' : 'PENDING';
  await run('INSERT INTO webhook_logs (transaction_id,webhook_url,request_payload,response_status,response_body,attempt,delivery_status,created_at) VALUES (?,?,?,?,?,?,?,?)',
    [id, t.webhook_url, body, res.status, res.text.slice(0, 4000), n, ok ? 'DELIVERED' : 'FAILED', iso()]);
  await run('UPDATE transactions SET webhook_status=?, webhook_response=?, webhook_next_at=? WHERE transaction_id=?',
    [state, res.text.slice(0, 4000), iso(Date.now() + 30000 * 2 ** (n - 1)), id]);
}

// ---------- API ----------
const app = express();
app.disable('x-powered-by');
if (env.VERCEL) app.set('trust proxy', 1);
// Dipanggil penjadwal eksternal karena setInterval tidak andal di Vercel
app.get('/internal/worker', async (req, res) => {
  if (!env.CRON_SECRET || !same(req.get('authorization') ?? '', `Bearer ${env.CRON_SECRET}`)) return res.status(401).json({ success: false });
  await worker();
  res.json({ success: true });
});
const hits = new Map();
const limit = (name, max) => (req, _res, next) => {
  const k = `${name}:${req.ip}`, now = Date.now();
  let h = hits.get(k);
  if (!h || h.reset < now) hits.set(k, h = { n: 0, reset: now + 60000 });
  next(++h.n > max ? new AppError(429, 'RATE_LIMITED', 'Terlalu banyak request') : undefined);
};
app.use(limit('all', 120), (req, _res, next) => {
  if (!same(req.get('x-api-key') ?? '', env.API_SECRET_KEY)) return next(new AppError(401, 'UNAUTHORIZED', 'API key tidak valid'));
  const key = req.get('x-proxy-key');
  if (key !== undefined && (!key || !env.PROXY_KEY || !same(key, env.PROXY_KEY))) return next(new AppError(403, 'INVALID_PROXY_KEY', 'X-Proxy-Key tidak valid'));
  req.proxy = key !== undefined;
  next();
}, express.json({ limit: '10kb' }));
const route = (fn) => async (req, res, next) => { try { await fn(req, res); } catch (e) { next(e); } };
const ok = (res, message, data, status = 200) => res.status(status).json({ success: true, message, data });

function phoneOf(v) {
  const p = String(v ?? '').trim().replace(/^\+?62|^0/, '62');
  if (!/^628\d{7,12}$/.test(p)) fail(400, 'INVALID_PHONE', 'Nomor telepon tidak valid');
  const allowed = (env.SPEEDCASH_ALLOWED_PHONES || '').split(',').map((x) => x.trim().replace(/^\+?62|^0/, '62')).filter(Boolean);
  if (allowed.length && !allowed.includes(p)) fail(403, 'PHONE_NOT_ALLOWED', 'Nomor tidak diizinkan');
  return p;
}

app.post('/api/otp/request', limit('otp', 5), route(async (req, res) => {
  const phone = phoneOf(req.body?.phone), uuid = crypto.randomUUID(), expires = iso(Date.now() + 300000);
  // Batas atomik: 1 per menit dan 5 per jam per nomor
  const ins = await run(`INSERT INTO otp_requests (phone,uuid,state,otp_status,created_at,expires_at)
    SELECT ?,?,'login','SENDING',?,? WHERE NOT EXISTS (SELECT 1 FROM otp_requests WHERE phone=? AND created_at>?)
    AND (SELECT COUNT(*) FROM otp_requests WHERE phone=? AND created_at>?)<5`,
    [phone, uuid, iso(), expires, phone, iso(Date.now() - 60000), phone, iso(Date.now() - 3600000)]);
  if (!ins.rowsAffected) fail(429, 'OTP_RATE_LIMITED', 'Tunggu sebelum meminta OTP lagi');
  try {
    const checked = await checkUser(phone, uuid, req.proxy);
    if (checked.rc !== '00') fail(400, 'CHECK_USER_FAILED', checked.rd ?? 'Pemeriksaan akun gagal');
    const r = await requestOtp(phone, uuid, req.proxy);
    if (r.rc !== '00') fail(502, 'OTP_SEND_FAILED', r.rd ?? 'OTP gagal dikirim');
    await run(`UPDATE otp_requests SET otp_status='SENT', request_response=? WHERE uuid=?`, [JSON.stringify({ rc: r.rc, rd: r.rd }), uuid]);
  } catch (e) {
    await run(`UPDATE otp_requests SET otp_status='FAILED', request_response=? WHERE uuid=?`, [JSON.stringify({ code: e.code }), uuid]);
    throw e;
  }
  ok(res, 'OTP sent', { phone, expires_at: expires });
}));

app.post('/api/otp/verify', limit('verify', 10), route(async (req, res) => {
  const phone = phoneOf(req.body?.phone), otp = String(req.body?.otp ?? '');
  if (!/^\d{4}$/.test(otp)) fail(400, 'INVALID_OTP_FORMAT', 'OTP harus 4 digit');
  const o = await one(`SELECT * FROM otp_requests WHERE phone=? AND otp_status='SENT' AND expires_at>? AND attempts<5 ORDER BY id DESC LIMIT 1`, [phone, iso()]);
  if (!o) fail(400, 'OTP_EXPIRED', 'Tidak ada permintaan OTP yang berlaku');
  const claim = await run(`UPDATE otp_requests SET otp_status='VERIFYING', attempts=attempts+1 WHERE id=? AND otp_status='SENT'`, [o.id]);
  if (!claim.rowsAffected) fail(409, 'OTP_IN_PROGRESS', 'OTP sedang diverifikasi');
  try {
    const login = await loginWithOtp(phone, otp, o.uuid, req.proxy);
    const idOutlet = outletId(login.data) ?? fail(502, 'OUTLET_NOT_FOUND', 'ID outlet tidak ada di data merchant; isi SPEEDCASH_ID_OUTLET');
    const now = iso(), ttl = Number(login.expires_in);
    await db.batch([
      { sql: `INSERT INTO speedcash_sessions (phone,access_token,id_outlet,merchant_data,token_type,expires_at,login_status,created_at,updated_at)
          VALUES (?,?,?,?,?,?,'ACTIVE',?,?) ON CONFLICT(phone) DO UPDATE SET access_token=excluded.access_token, id_outlet=excluded.id_outlet,
          merchant_data=excluded.merchant_data, token_type=excluded.token_type, expires_at=excluded.expires_at, login_status='ACTIVE', updated_at=excluded.updated_at`,
        args: [phone, seal(login.access_token), idOutlet, seal(JSON.stringify(login.data ?? null)), login.token_type ?? 'bearer', ttl > 0 ? iso(Date.now() + ttl * 1000) : null, now, now] },
      { sql: `UPDATE otp_requests SET otp_status='USED' WHERE id=?`, args: [o.id] }
    ], 'write');
    ok(res, 'Login successful', { phone, id_outlet: idOutlet });
  } catch (e) {
    await run(`UPDATE otp_requests SET otp_status='SENT' WHERE id=? AND otp_status='VERIFYING'`, [o.id]);
    throw e;
  }
}));

const view = (t) => ({ transaction_id: t.transaction_id, bill_number: t.bill_number, amount: Number(t.amount), status: t.status,
  qr_image_url: t.qr_image_url, created_at: t.created_at, expired_at: t.expired_at, paid_at: t.paid_at, webhook_status: t.webhook_status });

app.post('/api/payment/create', limit('create', 30), route(async (req, res) => {
  const { amount, description, webhook_url } = req.body ?? {};
  if (!Number.isSafeInteger(amount) || amount < MIN || amount > MAX) fail(400, 'INVALID_AMOUNT', `amount harus bilangan bulat ${MIN}-${MAX}`);
  if (typeof description !== 'string' || description.length > 200) fail(400, 'INVALID_DESCRIPTION', 'description harus string maks 200 karakter');
  if (typeof webhook_url !== 'string' || webhook_url.length > 2000) fail(400, 'INVALID_WEBHOOK', 'webhook_url wajib diisi');
  const idem = req.get('idempotency-key');
  if (!idem || idem.length > 100) fail(400, 'IDEMPOTENCY_KEY_REQUIRED', 'Header Idempotency-Key wajib (maks 100)');
  const hash = sha(JSON.stringify([amount, description, webhook_url])).toString('hex');
  const replay = async () => {
    const t = await one('SELECT * FROM transactions WHERE idempotency_key=?', [idem]);
    if (!t) return false;
    if (t.request_hash !== hash) fail(409, 'IDEMPOTENCY_CONFLICT', 'Idempotency-Key dipakai untuk request lain');
    let qr = { qr_image_url: t.qr_image_url, qr_image_data: null };
    if (t.status === 'PENDING') {
      if (!t.provider_response) fail(409, 'REQUEST_IN_PROGRESS', 'Request masih diproses');
      const s = await session(t.id_outlet);
      qr = await publishQr(t, await withSession(s, () => getQrisImage(s.token, t, req.proxy)));
    }
    ok(res, 'Existing payment', { ...view(t), ...qr });
    return true;
  };
  if (await replay()) return;
  await safeTarget(webhook_url);
  const s = await session();
  const id = `TRX-${crypto.randomBytes(8).toString('hex').toUpperCase()}`;
  const now = iso();
  let bill;
  // Nominal harus unik per outlet; jika bentrok, ditambah kode unik 1-999
  for (let i = 0; !bill; i++) {
    if (i === 50) fail(503, 'AMOUNT_UNAVAILABLE', 'Tidak ada nominal unik yang tersedia, coba lagi');
    const candidate = String(crypto.randomInt(1000000, 10000000));
    const payable = i === 0 ? amount : amount + crypto.randomInt(1, 1000);
    try {
      const ins = await run(`INSERT INTO transactions (transaction_id,bill_number,amount,description,id_outlet,phone,status,webhook_url,use_proxy,idempotency_key,request_hash,created_at,updated_at,expired_at)
        SELECT ?,?,?,?,?,?,'PENDING',?,?,?,?,?,?,? WHERE NOT EXISTS (SELECT 1 FROM transactions WHERE id_outlet=? AND amount=? AND status<>'FAILED' AND expired_at>?)`,
        [id, candidate, payable, description, s.id_outlet, s.phone, webhook_url, req.proxy ? 1 : 0, idem, hash, now, now, iso(Date.now() + TTL), s.id_outlet, payable, iso(Date.now() - 3600000)]);
      if (ins.rowsAffected) bill = candidate;
    } catch (e) {
      if (!/UNIQUE/i.test(e.message)) throw e;
      if (await replay()) return;
    }
  }
  const t = await one('SELECT * FROM transactions WHERE transaction_id=?', [id]);
  try {
    const r = await withSession(s, () => createQris(s.token, t, req.proxy));
    await run('UPDATE transactions SET provider_response=?, qr_image_url=?, updated_at=? WHERE transaction_id=?', [JSON.stringify(r), BASE_URL + qrPath(t), iso(), id]);
  } catch (e) {
    await run(`UPDATE transactions SET status='FAILED', provider_response=?, updated_at=? WHERE transaction_id=? AND status='PENDING'`, [JSON.stringify({ code: e.code, message: e.message }), iso(), id]);
    throw e;
  }
  // QR sudah dibuat: gagal ambil gambar bukan FAILED; ulangi dengan Idempotency-Key sama
  const image = await getQrisImage(s.token, t, req.proxy).catch(() => null);
  const created = { ...t, qr_image_url: BASE_URL + qrPath(t) };
  ok(res, 'Payment created successfully', { ...view(created), ...await publishQr(created, image) }, 201);
}));

app.get('/api/payment/mutation', route(async (req, res) => {
  const { transaction_id: tid, bill_number: bill } = req.query;
  const value = tid ?? bill;
  if (typeof value !== 'string' || !value) fail(400, 'MISSING_PARAMETER', 'Isi transaction_id atau bill_number');
  const sql = `SELECT * FROM transactions WHERE ${tid ? 'transaction_id' : 'bill_number'}=?`;
  const t = await one(sql, [value]) ?? fail(404, 'NOT_FOUND', 'Transaksi tidak ditemukan');
  await check(t.transaction_id, req.proxy);
  ok(res, 'Payment status', view(await one(sql, [value])));
}));

app.use((_req, _res, next) => next(new AppError(404, 'NOT_FOUND', 'Endpoint tidak ditemukan')));
app.use((e, _req, res, _next) => {
  const known = e instanceof AppError;
  const status = known ? e.status : e.status >= 400 && e.status < 500 ? e.status : 500;
  const code = known ? e.code : status < 500 ? 'BAD_REQUEST' : 'INTERNAL_ERROR';
  if (status >= 500) log('error', { code, name: e.name });
  res.status(status).json({ success: false, message: 'Operation failed', error: { code, details: known ? e.message : 'Request tidak dapat diproses' } });
});

// ---------- Database & worker ----------
await db.batch([
  `CREATE TABLE IF NOT EXISTS speedcash_sessions (id INTEGER PRIMARY KEY, phone TEXT UNIQUE NOT NULL, access_token TEXT NOT NULL, id_outlet TEXT NOT NULL,
    merchant_data TEXT, token_type TEXT, expires_at TEXT, login_status TEXT NOT NULL, created_at TEXT, updated_at TEXT)`,
  `CREATE TABLE IF NOT EXISTS otp_requests (id INTEGER PRIMARY KEY, phone TEXT NOT NULL, uuid TEXT UNIQUE NOT NULL, state TEXT, otp_status TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0, request_response TEXT, created_at TEXT, expires_at TEXT)`,
  `CREATE TABLE IF NOT EXISTS transactions (id INTEGER PRIMARY KEY, transaction_id TEXT UNIQUE NOT NULL, bill_number TEXT UNIQUE NOT NULL CHECK(bill_number<>''),
    amount INTEGER NOT NULL CHECK(amount>0), description TEXT, id_outlet TEXT, phone TEXT, status TEXT NOT NULL CHECK(status IN ('PENDING','SUCCESS','FAILED','EXPIRED')),
    qr_image_url TEXT, webhook_url TEXT, webhook_status TEXT, webhook_response TEXT, webhook_attempts INTEGER NOT NULL DEFAULT 0, webhook_next_at TEXT,
    provider_response TEXT, mutation_data TEXT, mutation_id TEXT UNIQUE, use_proxy INTEGER, idempotency_key TEXT UNIQUE, request_hash TEXT,
    last_checked_at TEXT, created_at TEXT, updated_at TEXT, paid_at TEXT, expired_at TEXT)`,
  `CREATE TABLE IF NOT EXISTS webhook_logs (id INTEGER PRIMARY KEY, transaction_id TEXT, webhook_url TEXT, request_payload TEXT, response_status INTEGER,
    response_body TEXT, attempt INTEGER, delivery_status TEXT, created_at TEXT)`
], 'write');
// Proses yang terputus saat restart dibuka kembali
await run(`UPDATE otp_requests SET otp_status='SENT' WHERE otp_status='VERIFYING'`);

let working = false;
async function worker() {
  if (working) return;
  working = true;
  try {
    for (const [k, h] of hits) if (h.reset < Date.now()) hits.delete(k);
    const pending = await run(`SELECT transaction_id FROM transactions WHERE status='PENDING' ORDER BY last_checked_at LIMIT 20`);
    for (const t of pending.rows) await check(t.transaction_id).catch((e) => log('check.failed', { id: t.transaction_id, code: e.code }));
    const hooks = await run(`SELECT transaction_id FROM transactions WHERE webhook_status='PENDING' AND webhook_next_at<=? LIMIT 20`, [iso()]);
    await Promise.allSettled(hooks.rows.map((t) => deliver(t.transaction_id)));
  } catch (e) { log('worker.error', { name: e.name }); } finally { working = false; }
}
if (!env.VERCEL) {
  setInterval(worker, 10000);
  const port = Number(env.PORT || 3000);
  app.listen(port, () => log('server.started', { port }));
}
export default app;

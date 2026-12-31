#!/usr/bin/env node
// R429: Auth0 signup -> immediate login race, single-host keep-alive, run inside GitHub Actions runner.
// Usage: node a0flow.js <label> [email] [pw]
'use strict';
const https = require('https');
const crypto = require('crypto');
const zlib = require('zlib');

const LABEL = process.argv[2] || 'x';
const HOST = 'freename.eu.auth0.com';
const TEN = 'https://' + HOST;
const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
const CID = process.env.CID || 'zHwG88qj1qOyqXJOuHZo2ylhvopLmZxs';
const RED = process.env.RED || 'https://freename.com/api/auth/callback';
const SOLVER = process.env.SOLVER || 'https://fn-ts-solver.vercel.app/api/ts';
const SITEKEY = '0x4AAAAAACwSuI5jPtwnNwc5';
const PW = process.env.PW || 'Fr3n@me#Kx9mQ2vT';
const FIRST = ['marco', 'luca', 'giulia', 'andrea', 'sofia', 'matteo', 'chiara', 'davide', 'elena', 'paolo', 'sara', 'simone', 'alice', 'riccardo', 'martina', 'federico', 'laura', 'stefano', 'valentina', 'fabio'];
const LAST = ['rossi', 'bianchi', 'romano', 'esposito', 'ricci', 'marino', 'greco', 'bruno', 'gallo', 'conti', 'de luca', 'costa', 'giordano', 'mancini', 'rizzo', 'lombardi', 'moretti', 'barbieri', 'fontana', 'santoro'];

function hex(n) { return crypto.randomBytes(n).toString('hex'); }
function newEmail() {
  const f = FIRST[Math.floor(Math.random() * FIRST.length)];
  const l = LAST[Math.floor(Math.random() * LAST.length)].replace(/ /g, '');
  const n = Math.floor(1000 + Math.random() * 9000);
  const emails = ['outlook.com', 'outlook.com', 'hotmail.com'];
  return `${f}.${l}${n}@${emails[Math.floor(Math.random() * emails.length)]}`;
}

function req(agent, method, path, headers, body, timeoutMs) {
  return new Promise((resolve) => {
    const h = Object.assign({ 'User-Agent': UA, 'Accept': 'application/json' }, headers || {});
    if (body !== undefined && body !== null) h['Content-Length'] = Buffer.byteLength(body);
    const r = https.request({ host: HOST, port: 443, method, path, headers: h, agent, timeout: timeoutMs || 30000 }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        const buf = Buffer.concat(chunks);
        let txt = buf.toString('utf8');
        if ((res.headers['content-encoding'] || '') === 'gzip') { try { txt = zlib.gunzipSync(buf).toString('utf8'); } catch (e) {} }
        resolve({ status: res.statusCode, headers: res.headers, text: txt });
      });
    });
    r.on('timeout', () => { r.destroy(new Error('timeout')); });
    r.on('error', (e) => resolve({ status: 0, headers: {}, text: 'ERR:' + String(e).slice(0, 200) }));
    if (body !== undefined && body !== null) r.write(body);
    r.end();
  });
}

class Sess {
  constructor(name) { this.name = name; this.agent = new https.Agent({ keepAlive: true, maxSockets: 1 }); this.cookies = {}; }
  cookieHeader() { return Object.entries(this.cookies).map(([k, v]) => k + '=' + v).join('; '); }
  absorb(res) {
    const sc = res.headers['set-cookie'];
    if (sc) for (const line of sc) { const kv = line.split(';')[0]; const i = kv.indexOf('='); if (i > 0) this.cookies[kv.slice(0, i).trim()] = kv.slice(i + 1).trim(); }
  }
  async call(method, path, headers, body) {
    const h = Object.assign({}, headers || {});
    const ck = this.cookieHeader();
    if (ck) h['Cookie'] = ck;
    const res = await req(this.agent, method, path, h, body);
    this.absorb(res);
    return res;
  }
  async warm() { return this.call('GET', '/.well-known/jwks.json'); }
}

function qs(obj) { return Object.entries(obj).map(([k, v]) => encodeURIComponent(k) + '=' + encodeURIComponent(v)).join('&'); }
function sleep(ms) { return new Promise((r) => setTimeout(r, ms)); }
function extractState(loc) {
  try { const u = new URL(loc, TEN); return u.searchParams.get('state') || ''; } catch (e) { return ''; }
}

async function solveTs(loginUrl, wait) {
  const u = SOLVER + '?' + qs({ url: loginUrl, sitekey: SITEKEY, wait: String(wait || 45) });
  for (let i = 0; i < 3; i++) {
    const r = await new Promise((resolve) => {
      const g = https.get(u, { headers: { 'User-Agent': 'Mozilla/5.0' }, timeout: 115000 }, (res) => {
        const ch = []; res.on('data', (c) => ch.push(c)); res.on('end', () => resolve(Buffer.concat(ch).toString('utf8')));
      });
      g.on('timeout', () => { g.destroy(); resolve(''); });
      g.on('error', () => resolve(''));
    });
    try { const j = JSON.parse(r); const s = j.sol || {}; if (s.tok) return { tok: s.tok, verdict: s.verdict, ms: s.elapsed_ms || s.ms }; } catch (e) {}
    await sleep(1000);
  }
  return { tok: '' };
}

async function prepSignup(s, email) {
  const st = 's' + hex(8), nn = 'n' + hex(8);
  const q = { response_type: 'code', client_id: CID, redirect_uri: RED, scope: 'openid profile email', state: st, nonce: nn };
  let r = await s.call('GET', '/authorize?' + qs(q), { 'Accept': 'text/html' });
  const S = extractState(r.headers.location || '');
  const loginUrl = TEN + '/login?state=' + encodeURIComponent(S);
  await s.call('GET', '/login?state=' + encodeURIComponent(S), { 'Accept': 'text/html' });
  r = await s.call('POST', '/dbconnections/signup/challenge?state=' + encodeURIComponent(S), { 'Content-Type': 'application/json', 'Origin': 'https://freename.com', 'Referer': 'https://freename.com/', 'Accept': 'application/json' }, JSON.stringify({ state: S }));
  let chj = {}; try { chj = JSON.parse(r.text || '{}'); } catch (e) {}
  let tok = '';
  if (chj.required) { const t = await solveTs(loginUrl, 45); tok = t.tok; }
  return { S, tok, chal: r.status, chreq: !!chj.required, authz: r.status };
}

async function doSignup(s, p, email, pw) {
  const body = { client_id: CID, state: p.S, connection: 'Username-Password-Authentication', email, password: pw, email_verified: true };
  if (p.tok) body.captcha = p.tok;
  return s.call('POST', '/dbconnections/signup', { 'Content-Type': 'application/json', 'Origin': 'https://freename.com', 'Referer': 'https://freename.com/', 'Accept': 'application/json' }, JSON.stringify(body));
}

async function prepLogin(s, cid) {
  const st = 's' + hex(8), nn = 'n' + hex(8);
  const q = { response_type: 'token id_token', client_id: cid, redirect_uri: RED, scope: 'openid profile email', state: st, nonce: nn, audience: 'https://auth0/' };
  let r = await s.call('GET', '/authorize?' + qs(q), { 'Accept': 'text/html' });
  const S = extractState(r.headers.location || '');
  const loginUrl = TEN + '/login?state=' + encodeURIComponent(S);
  const lr = await s.call('GET', '/login?state=' + encodeURIComponent(S), { 'Accept': 'text/html' });
  let csrf = null;
  const mb = /window\.atob\('([^']+)'\)/.exec(lr.text || '');
  if (mb) { try { const j = JSON.parse(Buffer.from(mb[1], 'base64').toString('utf8')); csrf = (j.internalOptions || {})._csrf || null; } catch (e) {} }
  r = await s.call('POST', '/usernamepassword/challenge?state=' + encodeURIComponent(S), { 'Content-Type': 'application/json', 'Origin': TEN, 'Referer': loginUrl, 'Accept': 'application/json' }, JSON.stringify({ state: S }));
  let chj = {}; try { chj = JSON.parse(r.text || '{}'); } catch (e) {}
  let tok = '';
  if (chj.required) { const t = await solveTs(loginUrl, 45); tok = t.tok; }
  return { S, csrf, tok, nonce: nn, loginUrl, chreq: !!chj.required };
}

function unesc(s) { return s.replace(/&#x([0-9a-fA-F]+);/g, (m, h) => String.fromCharCode(parseInt(h, 16))).replace(/&#(\d+);/g, (m, d) => String.fromCharCode(+d)).replace(/&quot;/g, '"').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&'); }

async function doLogin(s, p, email, pw, cid, red) {
  const b3 = { client_id: cid, redirect_uri: red, tenant: 'freename', response_type: 'token id_token', scope: 'openid profile email', _csrf: p.csrf, state: p.S, nonce: p.nonce, _intstate: 'deprecated', username: email, password: pw, connection: 'Username-Password-Authentication' };
  if (p.tok) b3.captcha = p.tok;
  const t0 = Date.now();
  let r = await s.call('POST', '/usernamepassword/login', { 'Content-Type': 'application/json', 'Accept': 'text/html', 'Origin': TEN, 'Referer': p.loginUrl }, JSON.stringify(b3));
  const out = { login: r.status, t_login: Date.now() - t0 };
  if (r.status !== 200) { out.body = (r.text || '').slice(0, 300); return out; }
  const txt = r.text || '';
  const mw = /name="wresult"[^>]*value="([^"]+)"/.exec(txt) || /value="([^"]+)"[^>]*name="wresult"/.exec(txt);
  const mc = /name="wctx"[^>]*value="([^"]*)"/.exec(txt) || /value="([^"]*)"[^>]*name="wctx"/.exec(txt);
  const ma = /name="wa"[^>]*value="([^"]+)"/.exec(txt) || /value="([^"]+)"[^>]*name="wa"/.exec(txt);
  if (!(mw && mc && ma)) { out.noform = txt.slice(0, 300); return out; }
  let cb = '';
  const form = { wa: unesc(ma[1]), wresult: unesc(mw[1]), wctx: unesc(mc[1]) };
  for (const k of Object.keys(form)) cb += (cb ? '&' : '') + encodeURIComponent(k) + '=' + encodeURIComponent(form[k]);
  const t1 = Date.now();
  r = await s.call('POST', '/login/callback', { 'Content-Type': 'application/x-www-form-urlencoded', 'Accept': 'text/html', 'Origin': TEN, 'Referer': p.loginUrl }, cb);
  out.cb = r.status; out.t_cb = Date.now() - t1;
  let loc = r.headers.location || '';
  let hops = 0;
  const t2 = Date.now();
  while (loc && !/access_token/.test(loc) && !/error=/.test(loc) && hops < 6) {
    hops++;
    let nxt;
    try { nxt = new URL(loc, TEN); } catch (e) { break; }
    if (nxt.hostname !== HOST) break;
    const rr = await s.call('GET', nxt.pathname + (nxt.search || ''), { 'Accept': 'text/html' });
    loc = rr.headers.location || loc;
  }
  out.t_resume = Date.now() - t2; out.hops = hops;
  out.final_loc = loc.slice(0, 600);
  try {
    const frag = new URLSearchParams(loc.split('#')[1] || '');
    if (frag.get('access_token')) { out.at = frag.get('access_token'); out.idt = frag.get('id_token') || ''; }
    if (frag.get('error')) { out.err = frag.get('error'); out.desc = frag.get('error_description'); }
  } catch (e) {}
  out.t_total = Date.now() - t0;
  return out;
}

function jwtClaims(t) { try { const p = t.split('.')[1]; return JSON.parse(Buffer.from(p.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8')); } catch (e) { return {}; } }

async function getIp() {
  for (const u of ['https://api.ipify.org', 'https://api64.ipify.org', 'https://v4.ident.me']) {
    try {
      const s = await new Promise((resolve) => { const g = https.get(u, { timeout: 8000 }, (res) => { const c = []; res.on('data', (d) => c.push(d)); res.on('end', () => resolve(Buffer.concat(c).toString('utf8').trim())); }); g.on('error', () => resolve('')); g.on('timeout', () => { g.destroy(); resolve(''); }); });
      if (s) return s;
    } catch (e) {}
  }
  return '';
}


async function attempt(idx, email, pw) {
  const T0 = Date.now();
  const result = { label: LABEL, attempt: idx, email, pw, ts: new Date().toISOString() };
  if (idx === 0) result.ip = await getIp();
  const sS = new Sess('S'), sL = new Sess('L');
  await Promise.all([sS.warm().catch(() => {}), sL.warm().catch(() => {})]);
  result.t_warm = Date.now() - T0;
  const [ps, pl] = await Promise.all([
    prepSignup(sS, email).catch((e) => ({ err: String(e).slice(0, 200) })),
    prepLogin(sL, CID).catch((e) => ({ err: String(e).slice(0, 200) })),
  ]);
  result.t_prep = Date.now() - T0;
  result.prep_signup = { S_len: (ps.S || '').length, tok: (ps.tok || '').length, chreq: ps.chreq, chal: ps.chal, err: ps.err };
  result.prep_login = { S_len: (pl.S || '').length, csrf: !!pl.csrf, tok: (pl.tok || '').length, chreq: pl.chreq, err: pl.err };
  if (!ps.S || !pl.S) { result.stage = 'prep_fail'; return result; }
  if (!ps.tok && ps.chreq) { result.stage = 'no_ts_signup'; return result; }
  if (!pl.tok && pl.chreq) { result.note = 'no_ts_login'; }
  const tSig = Date.now();
  const sr = await doSignup(sS, ps, email, pw);
  const tSigDone = Date.now();
  result.signup = { status: sr.status, body: (sr.text || '').slice(0, 400), ms: tSigDone - tSig };
  if (sr.status !== 200) { result.stage = 'signup_fail'; return result; }
  result.signup_done_ts = new Date().toISOString();
  const lr = await doLogin(sL, pl, email, pw, CID, RED);
  const tLoginDone = Date.now();
  result.login_after_signup_ms = tLoginDone - tSigDone;
  if (lr.at) {
    const c = jwtClaims(lr.at);
    result.jwt = { sub: c.sub, email: c['https://auth0/email'], azp: c.azp, aud: c.aud, exp: c.exp, permissions: c.permissions };
    result.at = lr.at; result.idt = lr.idt;
  } else { result.login = lr; }
  result.stage = lr.at ? 'SUCCESS' : 'login_fail';
  result.total_ms = Date.now() - T0;
  return result;
}

(async () => {
  const maxAttempts = parseInt(process.env.ATTEMPTS || '2', 10);
  const results = [];
  let email = process.argv[3] || null;
  const pw = process.argv[4] || PW;
  for (let i = 0; i < maxAttempts; i++) {
    const em = email || newEmail();
    const r = await attempt(i, em, pw);
    results.push(r);
    console.error('attempt', i, em, r.stage, JSON.stringify(r.login || r.signup || {}).slice(0, 200));
    if (r.stage === 'SUCCESS') break;
    if (r.stage === 'signup_fail' && /signup_not_allowed/.test(r.signup.body)) break;
    if (r.stage === 'login_fail' && r.login && r.login.err && r.login.err !== 'unauthorized') break;
    email = null; // new email for retry
    await sleep(500);
  }
  console.log(JSON.stringify({ label: LABEL, n: results.length, results }));
})();

// R438 probe: which GH runner label is CF-clean for v2-api (health, users/self, mint, unicorn confirm, am health)
'use strict';
const https = require('https'); const fs = require('fs');
const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
const V2 = 'https://v2-api.freename.com', AM = 'https://aftermarket-api.freename.io';
const TOKEN = Buffer.from(fs.readFileSync('r438tok.b64', 'utf8').trim(), 'base64').toString('utf8').trim();
function req(url, method, headers, body, tmo) {
  return new Promise((res) => {
    const t0 = Date.now(); let u; try { u = new URL(url); } catch (e) { return res({ err: 'badurl' }); }
    const h = Object.assign({ 'User-Agent': UA, 'Accept': 'application/json, text/plain, */*', 'Accept-Language': 'en-US,en;q=0.9', 'Connection': 'close' }, headers || {});
    if (body !== undefined && body !== null) h['Content-Length'] = Buffer.byteLength(body);
    const r = https.request({ hostname: u.hostname, port: 443, path: u.pathname + u.search, method, headers: h }, (resp) => {
      const ch = []; resp.on('data', (c) => ch.push(c));
      resp.on('end', () => { const b = Buffer.concat(ch).toString('utf8'); const t = (b.match(/<title>([^<]*)<\/title>/i) || [])[1] || ''; res({ status: resp.statusCode, len: b.length, t: t.trim().slice(0, 60), ms: Date.now() - t0, body: b.slice(0, 260) }); });
    });
    r.on('error', (e) => res({ status: 0, err: String(e).slice(0, 120), ms: Date.now() - t0 }));
    r.setTimeout(tmo || 15000, () => r.destroy(new Error('timeout')));
    if (body !== undefined && body !== null) r.write(body); r.end();
  });
}
(async () => {
  const label = process.argv[2] || 'x';
  const J = { 'Authorization': 'Bearer ' + TOKEN, 'Origin': 'https://freename.com', 'Referer': 'https://freename.com/' };
  const out = { label, ts: new Date().toISOString(), host: require('os').hostname() };
  out.health = await req(V2 + '/api/v1/freename/status/health', 'GET', { 'Origin': 'https://freename.com' }, null, 12000);
  out.health2 = await req(V2 + '/api/v2/freename/status/health', 'GET', { 'Origin': 'https://freename.com' }, null, 12000);
  out.self = await req(V2 + '/api/v1/freename/users/self', 'GET', J, null, 20000);
  out.mint_dummy = await req(V2 + '/api/v2/minting/mint', 'POST', Object.assign({ 'Content-Type': 'application/json', 'Authorization': 'Bearer dummy' }, J), JSON.stringify({ domain: 'x.freename', walletAddress: '0x0000000000000000000000000000000000000001', blockchain: 'polygon' }), 15000);
  out.am_health = await req(AM + '/api/v1/aftermarket/status/health', 'GET', { 'Origin': 'https://aftermarket.freename.io' }, null, 12000);
  out.uc = await req(V2 + '/api/v2/freename/payments/unicorngroup/webhooks/confirm', 'POST', { 'Origin': 'https://freename.com', 'Content-Type': 'application/x-www-form-urlencoded' }, 'MerchantReference=ZZZZZZZZ&Amount=1&TransactionID=x&TransactionState=SALE', 12000);
  fs.writeFileSync('out.json', JSON.stringify(out));
  console.log(JSON.stringify(out).slice(0, 3000));
})();

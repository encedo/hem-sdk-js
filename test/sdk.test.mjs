// End-to-end test of hem-sdk.js against an in-process mock of the device and
// the broker. Run: node --test test/sdk.test.mjs
//
// The mock speaks the wire format the SDK expects (see the PHP reference in
// hem-api-tester for the device side); it verifies the eJWT the SDK signs, so
// the password path is checked cryptographically, not only for shape.

import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import nodeCrypto from 'node:crypto';
import { readFileSync } from 'node:fs';
import { HEM, Broker, Attest, HemError, REQUIRED_SCOPES, jwtParse, messageHash, parseSignLogEntry, pairingCode, verifyLog, verifyLoggerKey, generateMnemonic, entropyToMnemonic, mnemonicToEntropy, validateMnemonic, BIP39_WORDS, hpkeSendExport } from '../hem-sdk.js';

const b64 = (bytes) => Buffer.from(bytes).toString('base64');
const b64url = (bytes) => Buffer.from(bytes).toString('base64url');
const fromB64 = (s) => new Uint8Array(Buffer.from(s.replace(/-/g, '+').replace(/_/g, '/'), 'base64'));
const json = (res, status, body) => {
  res.writeHead(status, { 'Content-Type': 'application/json' });
  res.end(body === undefined ? '' : JSON.stringify(body));
};
const strBytes = (s) => new Uint8Array(Buffer.from(s));
const fakeJwt = (payload) => `${b64url(Buffer.from('{"alg":"HS256"}'))}.${b64url(Buffer.from(JSON.stringify(payload)))}.sig`;

// ---- mock state ----------------------------------------------------------------
const state = {
  devKeys: null,          // X25519 key pair of the mock device
  spkB64: null,
  eid: 'eid-salt-1234',
  configNonce: null,      // what a password change proves possession against
  log: [],                // every request: { method, path, body }
  eventPolls: 0,          // 202 until this reaches eventReadyAfter
  eventReadyAfter: 2,
  eventAnswer: { authreply: 'reply-from-phone' },
  regPolls: 0,
  regReadyAfter: 1,
  deleted: [],
  provisioned: false,
  diagBuild: false,       // a DIAG (R&D) build returns csr / key next to crt
  uiChecks: 0,
  uiFails: false,
  fwChecks: 0,
  domainTaken: { my: true },
  paired: true,
  keys: [
    { kid: 'K1', label: 'git-signing', type: 'ATT,PKEY,ExDSA,ED25519', descr: Buffer.from('Commits and tags').toString('base64'), created: 1738454400, updated: 1738454400 },
    { kid: 'K2', label: 'wg-peer-03', type: 'PKEY,ECDH,CURVE25519', descr: Buffer.from('WireGuard identity').toString('base64'), created: 1738454401, updated: 1738454402 },
    { kid: 'K3', label: 'bob', type: 'ED25519', descr: '', created: 1751846400, updated: 1751846400 },
  ],
};

async function verifyEjwt(ejwt) {
  const [h, p, sig] = ejwt.split('.');
  const payload = JSON.parse(Buffer.from(p, 'base64url').toString());
  const userPub = await crypto.subtle.importKey('raw', fromB64(payload.iss), 'X25519', false, []);
  const shared = await crypto.subtle.deriveBits({ name: 'X25519', public: userPub }, state.devKeys.privateKey, 256);
  const key = await crypto.subtle.importKey('raw', shared, { name: 'HMAC', hash: 'SHA-256' }, false, ['verify']);
  const ok = await crypto.subtle.verify('HMAC', key, fromB64(sig), Buffer.from(`${h}.${p}`));
  return { ok, payload };
}

function readBody(req) {
  return new Promise((resolve) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => resolve(Buffer.concat(chunks)));
  });
}

async function handle(req, res) {
  const url = new URL(req.url, 'http://x');
  const raw = await readBody(req);
  const isJson = (req.headers['content-type'] ?? '').includes('json');
  const body = raw.length && isJson ? JSON.parse(raw.toString()) : null;
  const path = url.pathname;
  state.log.push({ method: req.method, path, body, raw, auth: req.headers.authorization ?? null });

  // ---- device ------------------------------------------------------------------
  if (path === '/dev/api/system/checkin' && req.method === 'GET') return json(res, 200, { check: 'c1' });
  if (path === '/dev/api/system/checkin' && req.method === 'POST') {
    assert.equal(body.checked, 'ok');
    return json(res, 200, { status: 'ok', newfws: 'v2.0.1+/x', newuis: null });
  }
  if (path === '/dev/api/system/version') return json(res, 200, { hwv: '1', blv: '1', fwv: state.fwv ?? '2', fws: 'x', conf: 'PPA' });
  // DEV-535: one device boot. A reboot gives a new spk, restarts the uptime and
  // refuses every token issued before it (401), as the firmware does.
  if (path === '/dev/api/system/status') return json(res, 200, { uptime: Math.floor((Date.now() - state.bootAt) / 1000) });
  if (path === '/dev/api/system/reboot') {
    if (staleToken(req)) return json(res, 401, { error: 'token of another boot' });
    await rebootMock();
    return json(res, 200, { rebooting: true });
  }
  if (path === '/dev/api/system/config' && req.method === 'GET' && staleToken(req)) return json(res, 401, { error: 'token of another boot' });
  if (path === '/dev/api/system/config' && req.method === 'GET') {
    return json(res, 200, { eid: state.eid, user: 'Ann', email: 'ann@example.com', hostname: 'my.ence.do', spk: state.spkB64, nonce: state.configNonce });
  }
  if (path === '/dev/api/system/config' && req.method === 'POST') {
    if (body.gen_csr) return json(res, 200, { genuine: 'GEN', csr: 'CSR' });
    if (!req.headers.authorization) {   // bootstrap
      if (!body.att) return json(res, 200);
      const att = { csr: b64([0x30, 0x82]) };
      if (body.att.crt) att.match = body.att.crt === b64([0x30, 0x01]);
      return json(res, 200, { att });
    }
    return json(res, 200, { updated: true, received: body });
  }
  if (path === '/dev/api/system/config/attestation' && req.method === 'POST') return json(res, 200, { attestation: 'eyJ.x.y' });
  if (path.startsWith('/dev/api/system/config/attestation')) {
    if (!state.provisioned) return json(res, 200, { genuine: 'GEN', csr: 'CSR', key: 'KEY' });
    return json(res, 200, state.diagBuild ? { genuine: 'GEN', crt: 'CERT', csr: 'CSR', key: 'KEY' } : { genuine: 'GEN', crt: 'CERT' });
  }
  if (path === '/dev/api/system/config/provisioning') { state.provisioned = true; return json(res, 200, { installed: true }); }
  if (path === '/dev/api/auth/token' && state.clockUnset) return json(res, 403, { error: 'the clock is not set' });   // DEV-535: a PPA after a boot, until the check-in
  if (path === '/dev/api/auth/token' && req.method === 'GET') return json(res, 200, { eid: state.eid, spk: state.spkB64, jti: 'jti-1' });   // no genuine: only auth/init has one
  if (path === '/dev/api/auth/token' && req.method === 'POST') {
    const { ok, payload } = await verifyEjwt(body.auth);
    if (!ok) return json(res, 401, { error: 'bad signature' });
    if (state.userIss && payload.iss !== state.userIss) return json(res, 401, { error: 'not the userkey' });   // DEV-532 test: a wrong password
    if (state.usesFull && payload.ctx?.u && payload.uses_force !== true) return json(res, 409);   // FW 1.4: 64 limited tokens live
    return json(res, 200, { token: fakeJwt({ scope: payload.scope, exp: payload.exp, sub: state.nextSub ?? 'U', boot: state.boot, ...(payload.ctx ? { ctx: payload.ctx } : {}) }) });
  }
  if (path === '/dev/api/auth/init' && req.method === 'GET') return json(res, 200, { eid: state.eid, spk: state.spkB64, jti: 'jti-init', exp: Math.floor(Date.now() / 1000) + 300 });
  if (path === '/dev/api/auth/init' && req.method === 'POST') {
    const { ok, payload } = await verifyEjwt(body.init);
    if (!ok) return json(res, 401, { error: 'bad signature' });
    state.initCfg = payload.cfg;
    state.initIss = payload.iss;
    return json(res, 200, { instanceid: 'INST-1', token: fakeJwt({ scope: 'system:config', sub: 'U', exp: Math.floor(Date.now() / 1000) + 28800 }) });
  }
  if (path === '/dev/api/auth/ext/request') { state.extAsked = body.scope; return json(res, 200, { authreq: 'AUTHREQ', epk: body.epk }); }
  // the phone answers with what was asked, unless a test sets what it approves (state.extGranted)
  if (path === '/dev/api/auth/ext/token' && state.usesFull && body.uses_force !== true) return json(res, 409);
  if (path === '/dev/api/auth/ext/token') return json(res, 200, { token: fakeJwt({ scope: state.extGranted ?? state.extAsked ?? 'remote', exp: Math.floor(Date.now() / 1000) + 300 }) });
  if (path === '/dev/api/keymgmt/update') return json(res, 200, {});
  if (path === '/dev/api/auth/ext/init' && state.phonesFull) return json(res, 409);   // FW 1.4 (DEV-560): 8 apps paired
  if (path === '/dev/api/auth/ext/init') return json(res, 200, { eid: state.eid, request: 'REQUEST-JWT' });
  if (path === '/dev/api/auth/ext/validate') return json(res, 200, { confirmed: body.pid });
  if (path === '/dev/api/auth/ext/mac') return json(res, 200, { nonce: 'N', mac: 'M', eid: state.eid });
  if (path === '/dev/api/system/upgrade/upload_fw' || path === '/dev/api/system/upgrade/upload_ui') {
    state.fwChecks = 0;
    state.upload = { bytes: raw.length, ct: req.headers['content-type'], disposition: req.headers['content-disposition'] };
    return json(res, 200);
  }
  // The device verifies in the background: 202 while at it, 200 with the result once done.
  // The device answers the check with a status and no body (API 1.3, upgrade/check_fw, check_ui).
  if (path === '/dev/api/system/upgrade/check_fw') {
    if (++state.fwChecks < 3) return json(res, 202);
    if (!state.fwChallenge) return json(res, 200);
    state.fwNonce = `N${state.fwChecks}`;   // FW 1.4 (DEV-530): every 200 is a new challenge
    return json(res, 200, { fws: 'x', newfws: 'y', epk: 'EPK', nonce: state.fwNonce, mac: 'MAC', genuine: 'G', sig: 'S' });
  }
  if (path === '/dev/api/system/upgrade/check_ui') return ++state.uiChecks === 1 ? json(res, 201) : json(res, state.uiFails ? 406 : 200);
  if (path === '/dev/api/system/upgrade/install_fw' && req.method === 'POST') {
    return body?.response === `R-${state.fwNonce}` ? json(res, 200, { installing: true }) : json(res, 406);
  }
  if (path === '/dev/api/system/upgrade/install_fw' && state.fwChallenge) return json(res, 404);   // FW 1.4: GET is gone
  if (path === '/dev/api/system/upgrade/install_fw') return json(res, 200, { installing: true });
  if (path === '/dev/api/keymgmt/create' || path === '/dev/api/keymgmt/derive') {
    if (body.attest && state.attestFails) return json(res, 200, { kid: 'NEW1', type: 'ATT,PKEY,ExDSA,' + body.type, label: body.label, created: 1, updated: 1, enabled: true, error: 'attestation failed' });
    if (body.attest) return json(res, 200, { kid: 'NEW1', type: 'ATT,PKEY,ExDSA,' + body.type, label: body.label, created: 1, updated: 1, enabled: true, attestation: 'eyJ.att.sig' });
    const flags = ['ATT', 'PKEY', 'ExDSA', ...(body.policy ? ['DESCR_RO', 'APPROVAL', 'POL'] : String(body.mode ?? '').includes('DESCR_RO') ? ['DESCR_RO'] : [])];
    return json(res, 200, { kid: 'NEW1', type: [...flags, body.type].join(','), label: body.label, created: 1738454400, updated: 1738454400, enabled: true,
      ...(body.nbf ? { nbf: body.nbf } : {}), ...(body.exp ? { exp: body.exp } : {}), ...(body.policy ? { policy: body.policy } : {}),
      ...(body.return_pubkey ? { pubkey: b64([1, 2, 3]) } : {}) });
  }
  if (path === '/dev/api/keymgmt/import') return json(res, 200, { kid: 'IMP1' });
  if (path.startsWith('/dev/api/keymgmt/get/')) return json(res, 200, { type: 'ATT,PKEY,ExDSA,ED25519', label: 'git-signing', pubkey: b64([9, 9]), created: 1738454400, updated: 1738454400, ...(state.keyExtra ?? {}) });
  if (path.startsWith('/dev/api/keymgmt/list/')) {
    // /list/<offset>/<limit>[/pubkey]; a CRC-broken record takes a slot but is not listed
    const [offset, limit] = path.split('/').slice(5, 7).map(Number);
    const slots = state.keys.slice(offset, offset + limit);
    const list = slots.filter((k) => !k.broken).map((k) => (path.endsWith('/pubkey') ? { ...k, pubkey: b64([7]) } : k));
    return json(res, 200, { offset, deleted: 1, invalid: slots.length - list.length, total: state.keys.length, listed: slots.length, list });
  }
  if (path === '/dev/api/keymgmt/search') {
    // state.matches: a paged search - `offset` skips matches, a page holds at most
    // `limit` and at most state.pageCut of them (the device's 3-PQC-keys cut).
    if (state.matches) {
      const n = Math.min(body.limit, state.pageCut ?? body.limit);
      const list = state.matches.slice(body.offset, body.offset + n);
      return json(res, 200, { offset: body.offset, deleted: 0, invalid: 0, total: 99, listed: list.length, list });
    }
    return json(res, 200, { offset: body.offset, deleted: 0, invalid: 0, total: 9, listed: 1, list: [state.keys[0]] });
  }
  if (path === '/dev/api/crypto/exdsa/verify' || path === '/dev/api/crypto/hmac/verify' || path === '/dev/api/crypto/pqc/mldsa/verify') {
    return json(res, 200, { verified: Buffer.from(body.msg, 'base64').toString() === 'good' });   // 200 either way, as the device does
  }
  if (path === '/dev/api/crypto/cipher/encrypt') return json(res, 200, { ciphertext: b64([1]), iv: b64([2]), tag: b64([3]) });
  if (path === '/dev/api/crypto/ecdh') {
    if (body.hkdf_args) return json(res, 200, { hkdf: body.hkdf_args.map((_, i) => b64([i + 1])) });
    return json(res, 200, { ecdh: b64(new Uint8Array(48)) });   // a P-384 raw secret
  }
  if (path === '/dev/api/crypto/exdsa/sign' || path === '/dev/api/crypto/pqc/mldsa/sign') return json(res, 200, { sign: b64([7, 7]) });
  if (path === '/dev/api/crypto/cipher/wrap') return json(res, 200, { wrapped: b64(new Uint8Array(40)) });
  if (path === '/dev/api/crypto/cipher/unwrap') return json(res, 200, { unwrapped: b64(new Uint8Array(5)) });
  if (path === '/dev/api/crypto/mac') {   // FW 1.4 (DEV-492): a tag, GMAC with its iv; or the verdict
    if (body.mac) return json(res, 200, { verified: body.mac === b64(new Uint8Array(16).fill(7)) });
    return json(res, 200, { mac: b64(new Uint8Array(16).fill(7)), ...(body.alg.endsWith('GMAC') ? { iv: b64(new Uint8Array(12).fill(1)) } : {}) });
  }
  if (path === '/dev/api/crypto/hmac/hash') return json(res, 200, { mac: b64(new Uint8Array(32)) });
  if (path.startsWith('/dev/api/storage/unlock')) return json(res, 200);
  if (path === '/dev/api/crypto/pqc/xwing/encaps') return json(res, 200, { alg: 'X-Wing', ss: b64(new Uint8Array(32)), ct: b64(new Uint8Array(1120)) });
  if (path === '/dev/api/crypto/pqc/xwing/decaps') return json(res, 200, { alg: 'X-Wing', ss: b64(new Uint8Array(32)) });
  if (path === '/dev/api/crypto/hpke/seal') return json(res, 200, { mode: 'base', suite: '647a-0001-0003', kem: 'X-Wing', kdf: 'HKDF-SHA256', aead: 'CHACHA20-POLY1305', enc: b64([1, 2]), ct: b64(new Uint8Array(22).fill(3)) });   // 'secret' + 16 B tag
  if (path === '/dev/api/crypto/hpke/open') return json(res, 200, { mode: 'base', suite: '647a-0001-0003', plaintext: b64(Buffer.from('opened')) });
  if (path === '/dev/api/crypto/kdf') return json(res, 200, { okm: b64(new Uint8Array(body.len)) });
  if (path === '/dev/api/crypto/hmac/otp') {
    if (body.code === undefined) return json(res, 200, { code: '287082', step: 1 });
    return json(res, 200, body.code === '287082' ? { verified: true, step: 59321047 } : { verified: false });
  }
  if (path.startsWith('/dev/api/crypto/random/')) return json(res, 200, { rnd: b64(new Uint8Array(Number(path.split('/').pop()))) });
  const defragReport = { used: 114848, keys: 243, deleted: 46, deleted_size: 12352, invalid: 0, duplicates: 0, reclaimable: true, reclaimable_size: 12352, reserved: 'idle' };
  if (path === '/dev/api/system/defrag/check') return json(res, 200, defragReport);
  if (path === '/dev/api/system/defrag/start') return json(res, state.defragStatus ?? 202, defragReport);
  if (path.startsWith('/dev/api/logger/key')) {
    // /logger/key/<nonce base64url> signs the label + the caller's nonce; without it, the label + a nonce of the device's own (DEV-519)
    const asked = path.split('/')[5];
    if (asked) return json(res, 200, { key: state.loggerKeyB64, nonce: b64(Buffer.from(asked, 'base64url')), nonce_signed: b64(new Uint8Array(await crypto.subtle.sign({ name: 'Ed25519' }, state.loggerPriv, Buffer.concat([Buffer.from(LOGGER_KEY_PROOF_LABEL), Buffer.from(asked, 'base64url')])))) });
    return json(res, 200, { key: state.loggerKeyB64, nonce: state.loggerNonce, nonce_signed: state.loggerNonceSig });
  }
  if (path.startsWith('/dev/api/logger/')) { res.writeHead(200, { 'Content-Type': 'text/plain' }); return res.end(state.logText); }

  // ---- attest.encedo.com -------------------------------------------------------
  if (path === '/att/v1/device/challenge') {
    // the challenge mode of attest.encedo.com (not live yet): what it answers, as specified
    if (state.attestBusy) return json(res, 503, { error: 'busy' });
    const popArgs = { sig: {}, ecdh: { verifier_eph_pub: b64(Buffer.alloc(33, 2)) }, kem: { ciphertext: b64(Buffer.alloc(1088, 3)) }, hpke: { enc: b64(Buffer.alloc(32, 4)) } };
    const request = { nonce: b64(Buffer.alloc(32, 1)), aud: body.aud };
    if (body.kid) request.kid = body.kid;
    if (body.pop) request.pop_args = popArgs[body.pop];
    return json(res, 200, { challenge: '0123456789abcdef0123456789abcdef', expires: 1797784000, request });
  }
  if (path === '/att/v1/device/validate' && body.challenge) {
    if (body.challenge !== '0123456789abcdef0123456789abcdef') return json(res, 200, { status: 'invalid', challenge: 'unknown' });
    return json(res, 200, { status: 'valid', expired: true, pop: 'export', skid: 'ab'.repeat(20), key: { kid: '00112233445566778899aabbccddeeff', type: 'CURVE25519', pubkey: b64(Buffer.alloc(32, 9)) }, bind: b64(Buffer.from('wg-pub')) });
  }
  if (path === '/att/v1/device/validate') return json(res, 200, { status: 'valid', expired: false });
  if (path.startsWith('/att/v1/device/skid/')) return json(res, 200, { known: true });
  if (path === '/att/v1/device/pki') {
    const PKIs = JSON.parse(readFileSync(new URL('./attest-test-pki.json', import.meta.url), 'utf8'));
    return json(res, 200, { certificates: [PKIs.root, PKIs.attestation, PKIs.custody].map((pem) => ({ subject: 'CN', issuer: 'CN', not_after: 0, sha256: '', pem })) });
  }

  // ---- broker ------------------------------------------------------------------
  if (path === '/brk/checkin') { assert.equal(body.check, 'c1'); return json(res, 200, { checked: 'ok' }); }
  if (path === '/brk/notify/session' && req.method === 'GET') return json(res, 200, { epk: 'EPK-anon' });
  if (path === '/brk/notify/session' && req.method === 'POST') return json(res, 200, { epk: 'EPK-' + body.eid, paired: state.paired });
  if (path === '/brk/notify/event/new') return json(res, 200, { eventid: 'EV1' });
  if (path === '/brk/notify/event/check/EV1') {
    state.eventPolls++;
    if (state.eventPolls < state.eventReadyAfter) return json(res, 202);
    return json(res, 200, state.eventAnswer);
  }
  if (path === '/brk/notify/event/EV1' && req.method === 'DELETE') { state.deleted.push('EV1'); return json(res, 200, { deleted: true }); }
  if (path === '/brk/notify/register/init') return json(res, 200, { rid: 'RID1', link: 'https://api.encedo.com/r/RID1' });
  if (path === '/brk/notify/register/check/RID1') {
    state.regPolls++;
    if (state.regPolls < state.regReadyAfter) return json(res, 202);
    return json(res, 200, { pid: 'PID9', reply: 'PHONE-REPLY' });
  }
  if (path === '/brk/notify/register/finalise/RID1') return json(res, 200, { paired: true, got: body });
  if (path === '/brk/notify/subscribers/list') return json(res, 200, [{ pid: 'PID9', label: 'Phone' }]);
  if (path === '/brk/notify/subscribers/delete') return json(res, 200, { deleted: body.pid });
  if (path === '/brk/notify/subscribers/test') return body.pid === 'GONE' ? json(res, 409, { e: 'token' }) : json(res, 200, { sent: true });
  if (path === '/brk/download/firmware/v2.0.1-_x/bin') { res.writeHead(200, { 'Content-Type': 'application/octet-stream' }); return res.end(Buffer.from([1, 2, 3, 4, 5])); }
  if (path === '/brk/firmware/validate') {
    if (state.fwValidate) return json(res, state.fwValidate.status, state.fwValidate.body);
    return json(res, 200, { iss: 'api.encedo.com', response: `R-${body.nonce}` });
  }
  if (path === '/brk/domain/predefs') return json(res, 200, { prefix: ['my', 'dev'] });
  if (path.startsWith('/brk/domain/check/')) return json(res, state.domainTaken[path.split('/').pop()] ? 200 : 404, {});
  if (path.startsWith('/brk/domain/register/')) {
    const tail = path.split('/').pop();
    // A custom prefix (one that sends a CSR) waits for an e-mail click: 201 + id, then a status to poll.
    if (req.method === 'POST' && body?.csr && tail !== 'my') { state.domainPolls = 0; return json(res, 201, { id: 'JOB-' + tail }); }
    if (req.method === 'GET' && tail.startsWith('JOB-')) {
      const n = ++state.domainPolls;
      if (n === 1) return json(res, 200, { status: 'pending' });
      if (n === 2) return json(res, 200, { status: 'email_confirmed' });
      return json(res, 200, { status: 'done', emp: 'E', key: 'K', crt: 'C', prefix: tail.slice(4) });
    }
    return json(res, 200, { emp: 'E', key: 'K', crt: 'C', prefix: tail, got: body });
  }
  if (path === '/brk/provisioning') return json(res, 200, { crt: 'CERT', genuine: body.genuine });
  if (path === '/brk/share/emailpubkey') return json(res, 200, { sent: true, got: body });

  json(res, 404, { error: 'unmocked ' + req.method + ' ' + path });
}

// DEV-535: a token carries the boot it was issued in; one of another boot is refused.
function staleToken(req) {
  const t = (req.headers.authorization ?? '').replace(/^Bearer /, '');
  if (!t) return false;
  const boot = jwtParse(t)?.boot;
  return boot !== undefined && boot !== state.boot;
}
async function rebootMock() {
  state.boot += 1;
  state.bootAt = Date.now();
  state.devKeys = await crypto.subtle.generateKey({ name: 'X25519' }, true, ['deriveBits']);
  state.spkB64 = b64(new Uint8Array(await crypto.subtle.exportKey('raw', state.devKeys.publicKey)));
}

let server, base;
before(async () => {
  state.boot = 1;
  state.bootAt = Date.now() - 3600_000;   // up for an hour
  state.devKeys = await crypto.subtle.generateKey({ name: 'X25519' }, true, ['deriveBits']);
  state.spkB64 = b64(new Uint8Array(await crypto.subtle.exportKey('raw', state.devKeys.publicKey)));
  server = http.createServer((req, res) => handle(req, res).catch((e) => json(res, 500, { error: e.message })));
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  base = `http://127.0.0.1:${server.address().port}`;
});
after(() => server.close());

// The mock listens on plain http, so a login needs allowPlainHttpLogin (DEV-532).
const mk = (opts = {}) => new HEM(`${base}/dev`, { broker: `${base}/brk`, allowPlainHttpLogin: true, ...opts });
const authPosts = () => state.log.filter((e) => e.path === '/dev/api/auth/token' && e.method === 'POST');

test('hemCheckin returns the device payload with update flags', async () => {
  const r = await mk().hemCheckin();
  assert.equal(r.status, 'ok');
  assert.equal(r.newfws, 'v2.0.1+/x');
});

test('a shared Broker instance can be passed in', async () => {
  const broker = new Broker(`${base}/brk`);
  const hem = new HEM(`${base}/dev`, { broker });
  assert.equal(hem.broker, broker);
  assert.equal(hem.broker.url, `${base}/brk`);
});

test('authorizePassword signs an eJWT the device accepts and caches the token', async () => {
  const hem = mk();
  const t1 = await hem.authorizePassword('correct horse', 'keymgmt:list', { expSeconds: 120 });
  const p = jwtParse(t1);
  assert.equal(p.scope, 'keymgmt:list');
  const before = state.log.length;
  const t2 = await hem.authorizePassword(null, 'keymgmt:list');
  assert.equal(t2, t1, 'second call is served from the cache');
  assert.equal(state.log.length, before, 'no request for a cached scope');
  const t3 = await hem.authorizePassword(null, 'system:config');
  assert.equal(jwtParse(t3).scope, 'system:config', 'escalation reuses derived keys without a password');
});

test('a password can be used once and not kept, and tokens are cached either way', async () => {
  const hem = mk();
  await hem.authorizePassword('correct horse', 'keymgmt:list', { remember: false });
  // The token is cached, so the scope it was taken for needs nothing more.
  assert.ok(await hem.authorizePassword(null, 'keymgmt:list'));
  // Another scope has no token and no key to make one with.
  await assert.rejects(hem.authorizePassword(null, 'keymgmt:gen'), (e) => e.code === 'auth_password_required');
  assert.ok(await hem.authorizePassword('correct horse', 'keymgmt:gen', { remember: false }));

  // Remembered, the key answers for every scope that follows.
  const kept = mk();
  await kept.authorizePassword('correct horse', 'keymgmt:list');
  assert.ok(await kept.authorizePassword(null, 'keymgmt:gen'), 'a scope it has no token for still works');
});

test('a remembered password signs with the session key of this boot, the same auth JWT the password makes (DEV-532)', async (t) => {
  const now = Date.now();
  t.mock.method(Date, 'now', () => now);   // one clock for both, so iat / exp match
  const kept = mk();
  await kept.authorizePassword('correct horse', 'keymgmt:list');
  assert.ok(await kept.authorizePassword(null, 'keymgmt:gen'), 'same spk: no password needed');
  const remembered = authPosts().at(-1).body.auth;

  await mk().authorizePassword('correct horse', 'keymgmt:gen');   // the same challenge, from the password
  assert.equal(authPosts().at(-1).body.auth, remembered, 'byte for byte: iss = user_pk, HS256 under K_s');
  assert.equal(JSON.parse(Buffer.from(remembered.split('.')[0], 'base64url').toString()).alg, 'HS256');
});

test('after the device reboots (a new spk) a remembered password is gone (DEV-532)', async () => {
  const hem = mk();
  await hem.authorizePassword('correct horse', 'keymgmt:list');
  const old = { devKeys: state.devKeys, spkB64: state.spkB64 };
  state.devKeys = await crypto.subtle.generateKey({ name: 'X25519' }, true, ['deriveBits']);
  state.spkB64 = b64(new Uint8Array(await crypto.subtle.exportKey('raw', state.devKeys.publicKey)));
  try {
    const signed = authPosts().length;
    await assert.rejects(hem.authorizePassword(null, 'keymgmt:gen'), (e) => e instanceof HemError && e.code === 'auth_password_required');
    assert.equal(authPosts().length, signed, 'nothing signed with the key of the old boot');

    const asked = state.log.length;
    await assert.rejects(hem.authorizePassword(null, 'keymgmt:gen'), (e) => e.code === 'auth_password_required');
    assert.equal(state.log.length, asked, 'the entry was dropped: the next call does not even ask for a challenge');

    assert.ok(await hem.authorizePassword('correct horse', 'keymgmt:gen'), 'typed again, it works on the new boot');
    assert.ok(await hem.authorizePassword(null, 'logger:get'), 'and is remembered for this one');
  } finally {
    Object.assign(state, old);
  }
});

test('keyCacheTtl ends a remembered password that many seconds after it was typed (DEV-532)', async (t) => {
  let now = Date.now();
  t.mock.method(Date, 'now', () => now);
  const hem = mk({ keyCacheTtl: 60 });
  await hem.authorizePassword('correct horse', 'keymgmt:list');
  now += 59_000;
  assert.ok(await hem.authorizePassword(null, 'keymgmt:gen'), 'inside the TTL');
  now += 2_000;
  const asked = state.log.length;
  await assert.rejects(hem.authorizePassword(null, 'logger:get'), (e) => e.code === 'auth_password_required');
  assert.equal(state.log.length, asked, 'known without asking the device');
  assert.ok(await hem.authorizePassword(null, 'keymgmt:list'), 'tokens already issued live by their own exp');

  const forever = mk({ keyCacheTtl: 0 });
  await forever.authorizePassword('correct horse', 'keymgmt:list');
  now += 10 * 86400_000;
  assert.ok(await forever.authorizePassword(null, 'keymgmt:gen'), '0: no limit of the SDK\'s own');
  forever.clearKeys();
  await assert.rejects(forever.authorizePassword(null, 'keymgmt:gen'), (e) => e.code === 'auth_password_required', 'clearKeys drops it');

  for (const bad of [-1, NaN, Infinity, '60']) {
    assert.throws(() => mk({ keyCacheTtl: bad }), (e) => e.code === 'invalid_arg', String(bad));
  }
});

test('a password, the 24 words, initialize and a password change over plain http are refused unless allowed; a cached token is still served (DEV-532)', async () => {
  const plain = new HEM(`${base}/dev`, { broker: `${base}/brk` });
  const sent = state.log.length;
  const refused = (e) => e instanceof HemError && e.code === 'plain_http_login';
  await assert.rejects(plain.authorizePassword('correct horse', 'keymgmt:list'), refused);
  await assert.rejects(plain.authorizePassword(null, 'keymgmt:list'), refused, 'with a remembered key or without');
  await assert.rejects(plain.authorizeMaster(await generateMnemonic(), 'system:config'), refused);
  await assert.rejects(plain.initialize({ mnemonic: await generateMnemonic() }, 'user-password'), refused, 'initialize');
  const exp = Math.floor(Date.now() / 1000) + 300;
  await assert.rejects(plain.setUserPassword(fakeJwt({ scope: 'system:config', sub: 'U', exp }), 'new one', { currentPassword: 'correct horse' }),
    refused, 'setUserPassword with a U token');
  await assert.rejects(plain.setUserPassword(fakeJwt({ scope: 'system:config', sub: 'M', exp }), 'new one'), refused, 'and with an M token');
  assert.equal(state.log.length, sent, 'nothing was sent');

  // authorizeRemote is not affected, and the token it brings needs no login to be handed out again
  const remote = await plain.authorizeRemote('keymgmt:list', { pollInterval: 5 });
  assert.equal(await plain.authorizePassword(null, 'keymgmt:list'), remote);

  assert.ok(await mk().authorizePassword('correct horse', 'keymgmt:list'), 'allowPlainHttpLogin: true lets it through');
  await assert.rejects(new HEM('https://hem.invalid').authorizePassword(null, 'keymgmt:list'), (e) => e.code === 'auth_password_required',
    'an https base URL is not refused');
});

test('the 24 words are never remembered (DEV-532)', async () => {
  const hem = mk();
  state.nextSub = 'M';
  try {
    assert.ok(await hem.authorizeMaster(await generateMnemonic(), 'system:config'));
  } finally {
    delete state.nextSub;
  }
  await assert.rejects(hem.authorizePassword(null, 'keymgmt:list'), (e) => e.code === 'auth_password_required');
});

test('a password the device refuses is not remembered and does not replace the remembered one (DEV-532)', async () => {
  const hem = mk();
  await hem.authorizePassword('correct horse', 'keymgmt:list');
  state.userIss = JSON.parse(Buffer.from(authPosts().at(-1).body.auth.split('.')[1], 'base64url').toString()).iss;
  try {
    const fresh = mk();
    await assert.rejects(fresh.authorizePassword('wrong horse', 'keymgmt:list'), (e) => e.code === 'http_401');
    await assert.rejects(fresh.authorizePassword(null, 'keymgmt:gen'), (e) => e.code === 'auth_password_required');
    await assert.rejects(hem.authorizePassword('wrong horse', 'keymgmt:gen'), (e) => e.code === 'http_401');
    assert.ok(await hem.authorizePassword(null, 'keymgmt:gen'), 'the remembered password still answers');
  } finally {
    delete state.userIss;
  }
});

test('a password change sends the new public key and a proof it can be used', async () => {
  state.configNonce = b64(crypto.getRandomValues(new Uint8Array(32)));
  const hem = mk();
  const token = await hem.authorizePassword('correct horse', 'system:config');
  const signin = state.log.filter((e) => e.path === '/dev/api/auth/token' && e.method === 'POST').at(-1).body;
  const currentPub = JSON.parse(Buffer.from(signin.auth.split('.')[1], 'base64url').toString()).iss;

  // A password-issued token (sub U) needs the current password too (firmware DEV-519).
  await assert.rejects(hem.setUserPassword(token, 'a new password'), (e) => e.code === 'current_password_required');
  await assert.rejects(hem.setUserPassword(token, 'a new password', 'correct horse'), (e) => e.code === 'invalid_arg',
    'the current password goes in the options');
  await hem.setUserPassword(token, 'a new password', { currentPassword: 'correct horse' });

  const sent = state.log.filter((e) => e.path === '/dev/api/system/config' && e.method === 'POST').at(-1).body;
  assert.deepEqual(Object.keys(sent).sort(), ['userkey', 'userkey_hmac', 'userkey_nonce']);
  assert.equal(sent.userkey_nonce, state.configNonce);
  assert.equal(fromB64(sent.userkey).length, 32, 'a public key, not a password');

  // The device checks the proof by doing the same ECDH from its side, with the new key and the current one.
  const ecdh = async (pubB64) => {
    const pub = await crypto.subtle.importKey('raw', fromB64(pubB64), 'X25519', false, []);
    return new Uint8Array(await crypto.subtle.deriveBits({ name: 'X25519', public: pub }, state.devKeys.privateKey, 256));
  };
  const both = new Uint8Array([...await ecdh(sent.userkey), ...await ecdh(currentPub)]);
  const key = await crypto.subtle.importKey('raw', both, { name: 'HMAC', hash: 'SHA-256' }, false, ['verify']);
  assert.equal(await crypto.subtle.verify('HMAC', key, fromB64(sent.userkey_hmac), fromB64(state.configNonce)), true);

  // And the key really is the one that password derives to.
  const same = mk();
  await same.authorizePassword('a new password', 'system:config');
  const proof = state.log.filter((e) => e.path === '/dev/api/auth/token' && e.method === 'POST').at(-1).body;
  const payload = JSON.parse(Buffer.from(proof.auth.split('.')[1], 'base64url').toString());
  assert.equal(payload.iss, sent.userkey, 'the module can now be unlocked with it');
});

test('a password change with the 24 words needs no current password', async () => {
  state.configNonce = b64(crypto.getRandomValues(new Uint8Array(32)));
  const hem = mk();
  state.nextSub = 'M';   // the mock module answers as to the master key
  let token;
  try {
    token = await hem.authorizeMaster(await generateMnemonic(), 'system:config');
  } finally {
    delete state.nextSub;
  }
  await hem.setUserPassword(token, 'forgotten one replaced');

  const sent = state.log.filter((e) => e.path === '/dev/api/system/config' && e.method === 'POST').at(-1).body;
  const pub = await crypto.subtle.importKey('raw', fromB64(sent.userkey), 'X25519', false, []);
  const shared = await crypto.subtle.deriveBits({ name: 'X25519', public: pub }, state.devKeys.privateKey, 256);
  const key = await crypto.subtle.importKey('raw', shared, { name: 'HMAC', hash: 'SHA-256' }, false, ['verify']);
  assert.equal(await crypto.subtle.verify('HMAC', key, fromB64(sent.userkey_hmac), fromB64(state.configNonce)), true,
    'the proof is over the new key alone');
});

test('authorising with the master secret never reuses a token the words did not make', async () => {
  const hem = mk();
  await hem.authorizePassword('correct horse', 'system:config');    // a cached token for that scope
  assert.equal(hem.tokens.length, 1);

  const mnemonic = await generateMnemonic();
  await assert.rejects(hem.authorizeMaster(mnemonic.replace(/^\S+/, 'zoo'), 'system:config'), (e) => e.code === 'mnemonic_checksum',
    'the cached token must not stand in for checking the words');
  await assert.rejects(hem.authorizeMaster('four words only here', 'system:config'), (e) => /mnemonic/.test(e.code));

  const before = state.log.filter((e) => e.path === '/dev/api/auth/token' && e.method === 'POST').length;
  await hem.authorizeMaster(mnemonic, 'system:config');
  const after = state.log.filter((e) => e.path === '/dev/api/auth/token' && e.method === 'POST');
  assert.equal(after.length, before + 1, 'it went to the device with the master key');
  const payload = JSON.parse(Buffer.from(after.at(-1).body.auth.split('.')[1], 'base64url').toString());
  const fromWords = await mnemonicToEntropy(mnemonic);
  assert.notEqual(payload.iss, undefined);
  assert.equal(fromWords.length, 32);
});

test('the token cache can be looked at without handing out the tokens', async () => {
  const hem = mk();
  assert.deepEqual(hem.tokens, []);
  await hem.authorizePassword('correct horse', 'keymgmt:list', { expSeconds: 120 });
  await hem.authorizePassword(null, 'logger:get');
  assert.deepEqual(hem.tokens.map((t) => t.scope).sort(), ['keymgmt:list', 'logger:get']);
  assert.ok(hem.tokens.every((t) => typeof t.exp === 'number' && !('token' in t)), 'scope and expiry, nothing else');
  hem.clearCache();
  assert.deepEqual(hem.tokens, []);
});

test('authorizeRemote sends the scope and the optional ctx / note; the lifetime is the phone\'s', async () => {
  const hem = mk();
  await hem.authorizeRemote('system:config', { pollInterval: 5, ctx: 'session-7', note: 'Sign invoice 12/2026' });
  const sent = state.log.filter((e) => e.path === '/dev/api/auth/ext/request').at(-1).body;
  assert.equal(sent.scope, 'system:config');
  assert.equal(sent.ctx, 'session-7');
  assert.equal(sent.note, 'Sign invoice 12/2026');
  assert.ok(sent.epk, 'and the broker session key it belongs to');
  assert.equal('exp' in sent, false, 'ext/request has no exp: the authreply sets the token lifetime');
  hem.clearKeys();
  await hem.authorizeRemote('keymgmt:list', { pollInterval: 5 });
  const plain = state.log.filter((e) => e.path === '/dev/api/auth/ext/request').at(-1).body;
  assert.deepEqual(Object.keys(plain).sort(), ['epk', 'scope']);
});

test('authorizeRemote ttl: the period asked for goes in ctx as ttl=<s>, after the caller\'s ctx and uv', async () => {
  const hem = mk();
  const sentCtx = () => state.log.filter((e) => e.path === '/dev/api/auth/ext/request').at(-1).body.ctx;
  await hem.authorizeRemote('system:config', { pollInterval: 5, ttl: 3600 });
  assert.equal(sentCtx(), 'ttl=3600');
  hem.clearKeys();
  await hem.authorizeRemote('keymgmt:list', { pollInterval: 5, ctx: 'oidc', require: { uv: 'pin' }, ttl: 900 });
  assert.equal(sentCtx(), 'oidc;uv=pin;ttl=900');
  for (const bad of [59, 43_201, 1.5, '900']) {
    await assert.rejects(hem.authorizeRemote('keymgmt:list', { ttl: bad }), (e) => e.code === 'invalid_arg', String(bad));
  }
});

test('authorizeRemote require: what the app must ask of its user goes in ctx', async () => {
  const hem = mk();
  const sentCtx = () => state.log.filter((e) => e.path === '/dev/api/auth/ext/request').at(-1).body.ctx;
  await hem.authorizeRemote('keymgmt:use:00112233445566778899aabbccddeeff', { pollInterval: 5, require: { uv: 'bio' } });
  assert.equal(sentCtx(), 'uv=bio');
  hem.clearKeys();
  await hem.authorizeRemote('keymgmt:list', { pollInterval: 5, ctx: 'oidc', require: { uv: 'pin' } });
  assert.equal(sentCtx(), 'oidc;uv=pin', 'joined to the caller\'s ctx');
  hem.clearKeys();
  await hem.authorizeRemote('keymgmt:list', { pollInterval: 5, require: {} });
  assert.equal(sentCtx(), undefined, 'nothing required: no ctx');
  await assert.rejects(hem.authorizeRemote('keymgmt:list', { require: { uv: 'face' } }), (e) => e.code === 'invalid_arg');
  await assert.rejects(hem.authorizeRemote('keymgmt:list', { require: { level: 3 } }), (e) => e.code === 'invalid_arg');
  await assert.rejects(hem.authorizeRemote('keymgmt:list', { ctx: 'x'.repeat(60), require: { uv: 'bio' } }), (e) => e.code === 'fw_unsupported', 'over 64 bytes: firmware 1.4');
});

test('authorizeRemote polls the broker until the phone answers', async () => {
  state.eventPolls = 0; state.eventReadyAfter = 3; state.deleted = [];
  let pending = 0, seenEvent = null;
  const token = await mk().authorizeRemote('remote', { pollInterval: 10, onPending: () => pending++, onEvent: (id) => { seenEvent = id; } });
  assert.equal(jwtParse(token).scope, 'remote');
  assert.equal(seenEvent, 'EV1');
  assert.equal(pending, 3);
  assert.deepEqual(state.deleted, [], 'a completed event is not deleted');
});

test('authorizeRemote withdraws the event when cancelled', async () => {
  state.eventPolls = 0; state.eventReadyAfter = 1000; state.deleted = [];
  const ac = new AbortController();
  setTimeout(() => ac.abort(), 30);
  await assert.rejects(mk().authorizeRemote('remote', { pollInterval: 10, signal: ac.signal }), (e) => e instanceof HemError && e.code === 'aborted');
  assert.deepEqual(state.deleted, ['EV1']);
});

test('authorizeRemote withdraws the event on timeout and reports denial', async () => {
  state.eventPolls = 0; state.eventReadyAfter = 1000; state.deleted = [];
  await assert.rejects(mk().authorizeRemote('remote', { pollInterval: 10, pollTimeout: 40 }), (e) => e.code === 'timeout');
  assert.deepEqual(state.deleted, ['EV1']);
  state.eventPolls = 0; state.eventReadyAfter = 1; state.eventAnswer = { deny: true };
  await assert.rejects(mk().authorizeRemote('remote2', { pollInterval: 10 }), (e) => e.code === 'denied');
  state.eventAnswer = { authreply: 'reply-from-phone' };
});

test('registerExtAuth builds the QR payload with the request hash and completes the pairing', async () => {
  state.regPolls = 0; state.regReadyAfter = 2;
  const hem = mk();
  const token = await hem.authorizePassword('correct horse', 'system:config');
  let qr = null;
  const result = await hem.registerExtAuth(token, { pollInterval: 10, onQrCode: (text, payload) => { qr = { text, payload }; } });
  const expectedHash = b64(new Uint8Array(await crypto.subtle.digest('SHA-256', Buffer.from('REQUEST-JWT'))));
  assert.deepEqual(JSON.parse(qr.text), { link: 'https://api.encedo.com/r/RID1', hash: expectedHash, user: 'Ann', email: 'ann@example.com', hostname: 'my.ence.do' });
  assert.deepEqual(Object.keys(qr.payload), ['link', 'hash', 'user', 'email', 'hostname'], 'key order is what the phone parses');
  assert.equal(result.paired, true);
  assert.deepEqual(result.got, { confirmed: 'PID9' }, 'device confirmation is forwarded to finalise');
  const validate = state.log.find((l) => l.path === '/dev/api/auth/ext/validate');
  assert.deepEqual(validate.body, { pid: 'PID9', reply: 'PHONE-REPLY' });
});

test('jwtParse reads the payload as UTF-8 (a ctx with Polish letters, found live 2026-12-01)', () => {
  const payload = Buffer.from(JSON.stringify({ ctx: 'ąę;uv=pin', note: 'Zażółć 🔐' })).toString('base64url');
  assert.deepEqual(jwtParse(`eyJhbGciOiJIUzI1NiJ9.${payload}.x`), { ctx: 'ąę;uv=pin', note: 'Zażółć 🔐' });
});

test('pairingCode: six digits from SHA-256("encedo-pair-code" + reply), the vectors the Authenticator checks too', async () => {
  assert.equal(await pairingCode('PHONE-REPLY'), '515646');
  assert.equal(await pairingCode('eyJhbGciOiJIUzI1NiJ9.e30.x'), '331103');
});

test('registerExtAuth onReply: the code of the reply is asked about before the device is told; false stops it', async () => {
  const hem = mk();
  const token = await hem.authorizePassword('correct horse', 'system:config');
  let asked = null;
  state.regPolls = 0; state.regReadyAfter = 1;
  const before = state.log.filter((l) => l.path === '/dev/api/auth/ext/validate').length;
  await assert.rejects(hem.registerExtAuth(token, { pollInterval: 10, onReply: (code, pid) => { asked = { code, pid }; return false; } }), (e) => e.code === 'pair_refused');
  assert.deepEqual(asked, { code: '515646', pid: 'PID9' });
  assert.equal(state.log.filter((l) => l.path === '/dev/api/auth/ext/validate').length, before, 'the device never saw the reply');
  state.regPolls = 0; state.regReadyAfter = 1;
  const result = await hem.registerExtAuth(token, { pollInterval: 10, onReply: async () => true });
  assert.equal(result.paired, true);
});

test('paired authenticators: mac carries epk, list and delete round-trip', async () => {
  const hem = mk();
  const token = await hem.authorizePassword('correct horse', 'system:config');
  const mac = await hem.getExtAuthMac(token);
  assert.deepEqual(mac, { nonce: 'N', mac: 'M', eid: state.eid, epk: 'EPK-' + state.eid });
  assert.deepEqual(await hem.listExtAuth(token), [{ pid: 'PID9', label: 'Phone' }]);
  assert.deepEqual(await hem.deleteExtAuth(token, 'PID9'), { deleted: 'PID9' });
  const del = state.log.filter((l) => l.path === '/brk/notify/subscribers/delete').pop();
  assert.equal(del.body.pid, 'PID9');
  assert.equal(del.body.epk, 'EPK-' + state.eid);
  state.paired = true;
  assert.equal(await hem.hasExtAuth(), true);
  state.paired = false;
  assert.equal(await hem.hasExtAuth(), false);
});

test('broker downloads return bytes and domain helpers map status codes', async () => {
  const broker = new Broker(`${base}/brk`);
  const fw = await broker.download('firmware', 'v2.0.1+/x');
  assert.ok(fw instanceof Uint8Array);
  assert.deepEqual([...fw], [1, 2, 3, 4, 5]);
  assert.deepEqual(await broker.domainPredefs(), { prefix: ['my', 'dev'] });
  assert.equal(await broker.domainTaken('my'), true);
  assert.equal(await broker.domainTaken('free'), false);
  const share = await broker.shareEmailPubkey('bob@example.com', { kid: 'K1' });
  assert.equal(share.got.email, 'bob@example.com');
  assert.deepEqual(JSON.parse(Buffer.from(share.got.msg, 'base64').toString()), { kid: 'K1' });
});

test('registerDomain asks for a CSR, registers and installs the tls block', async () => {
  const hem = mk();
  const token = await hem.authorizePassword('correct horse', 'system:config');
  const tls = await hem.registerDomain(token, 'my', { ip: '192.168.7.1' });
  assert.equal(tls.prefix, 'my');
  assert.deepEqual(tls.got, { genuine: 'GEN', csr: 'CSR', ip: '192.168.7.1' });
  const install = state.log.filter((l) => l.path === '/dev/api/system/config' && l.method === 'POST').pop();
  assert.deepEqual(install.body, { tls });
  assert.ok(install.auth?.startsWith('Bearer '), 'config writes carry the token');
  const epa = await hem.registerDomain(token, 'my', { cname: 'k7f3q2.cloud.ence.do' });
  assert.deepEqual(epa.got, { genuine: 'GEN', csr: 'CSR', cname: 'k7f3q2.cloud.ence.do' }, 'an EPA names its technical name, not an address');
  const again = await hem.registerDomain(token, 'my', { newCertificate: false });
  assert.deepEqual(again.got, { genuine: 'GEN' }, 're-registration sends the attestation only');
  assert.ok(state.log.some((l) => l.path === '/dev/api/system/config/attestation'), 'taken from config/attestation: the auth challenge carries none');
});

test('a prefix of the owner\'s choosing is confirmed by e-mail before the tls block arrives', async () => {
  const hem = mk();
  const token = await hem.authorizePassword('correct horse', 'system:config');
  const seen = [];
  const tls = await hem.registerDomain(token, 'alice', { ip: '192.168.7.1', pollInterval: 5, onPending: (st) => seen.push(st) });
  assert.deepEqual(seen, ['pending', 'email_confirmed']);
  assert.equal(tls.crt, 'C');
  assert.equal(tls.prefix, 'alice');
  const install = state.log.filter((l) => l.path === '/dev/api/system/config' && l.method === 'POST').pop();
  assert.deepEqual(install.body, { tls }, 'what the poll ended with is what the device gets');
  assert.deepEqual(await hem.broker.domainStatus('JOB-alice'), { status: 'done', emp: 'E', key: 'K', crt: 'C', prefix: 'alice' });
});

test('provision installs a certificate once and is a no-op afterwards', async () => {
  state.provisioned = false;
  const hem = mk();
  const cert = await hem.provision();
  assert.deepEqual(cert, { crt: 'CERT', genuine: 'GEN' });
  assert.equal(state.provisioned, true);
  assert.equal(await hem.provision(), null);
  state.diagBuild = true;
  const installs = state.log.filter((l) => l.path === '/dev/api/system/config/provisioning').length;
  assert.equal(await hem.provision(), null, 'a DIAG build returns csr next to crt: still provisioned');
  assert.equal(state.log.filter((l) => l.path === '/dev/api/system/config/provisioning').length, installs, 'no second install');
  state.diagBuild = false;
});

test('the firmware check answers null while the device is still at it, and waitFirmwareCheck polls through', async () => {
  const hem = mk();
  const token = await hem.authorizePassword('correct horse', 'system:upgrade');
  await hem.uploadFirmware(token, new Uint8Array([1, 2, 3]));
  assert.equal(await hem.checkFirmware(token), null, '202: not done');
  let pending = 0;
  const result = await hem.waitFirmwareCheck(token, { pollInterval: 5, onPending: () => pending++ });
  assert.equal(result, true, '200 has no body: a pass is true, not null');
  assert.equal(pending, 1, 'one more 202 before the 200');
  assert.deepEqual(await hem.installFirmware(token), { installing: true });
});

test('uploads go under the only names the device takes (Node transport)', async () => {
  const hem = mk();
  const token = await hem.authorizePassword('correct horse', 'system:upgrade');
  await hem.uploadFirmware(token, new Uint8Array(1000));
  assert.equal(state.upload.bytes, 1000);
  assert.equal(state.upload.ct, 'application/octet-stream');
  assert.match(state.upload.disposition, /filename="firmware\.bin"/);
  await hem.uploadFirmware(token, Buffer.from(':10000000FFFF\n'));
  assert.match(state.upload.disposition, /filename="firmware\.hex"/, 'Intel HEX is told by its first byte');
  await hem.uploadFirmware(token, new Uint8Array([0x3a, 1]), { format: 'bin' });
  assert.match(state.upload.disposition, /filename="firmware\.bin"/, 'unless the caller says otherwise');
  await hem.uploadUi(token, new Uint8Array(10));
  assert.match(state.upload.disposition, /filename="webroot\.tar"/);
});

test('getVersion honours timeoutMs as a cancelled request', async () => {
  const hem = new HEM('http://127.0.0.1:9', { broker: `${base}/brk` });   // nothing listens on port 9
  await assert.rejects(hem.getVersion({ timeoutMs: 200 }), (e) => e instanceof HemError && (e.code === 'network' || e.code === 'timeout'));
});

// ---- audit log (format v2) -----------------------------------------------------------
// A file as the firmware writes it: a header certifying a per-file Ed25519 key
// with the device log key, every line signed with the per-file key, a key
// rotation at a day change (LOGGER_KEY_ROTATE naming the next key, then its header).
const ed = async (priv, bytes) => new Uint8Array(await crypto.subtle.sign({ name: 'Ed25519' }, priv, bytes));
const LOGGER_KEY_PROOF_LABEL = 'encedo-logger-key:v1:';   // GET /api/logger/key: the device signs this label + the nonce (firmware DEV-519)
const rawPub = async (kp) => new Uint8Array(await crypto.subtle.exportKey('raw', kp.publicKey));

async function buildLog() {
  const dev = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
  state.loggerPriv = dev.privateKey;
  state.loggerKeyB64 = b64(await rawPub(dev));
  const proof = crypto.getRandomValues(new Uint8Array(32));   // what /api/logger/key signs without a nonce of ours
  state.loggerNonce = b64(proof);
  state.loggerNonceSig = b64(await ed(dev.privateKey, Buffer.concat([Buffer.from(LOGGER_KEY_PROOF_LABEL), proof])));
  state.loggerNonceSigRaw = b64(await ed(dev.privateKey, proof));   // what firmware before DEV-519 sent: the nonce alone

  const file1 = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
  const file2 = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
  const pub1 = await rawPub(file1), pub2 = await rawPub(file2);
  const header = async (pub) => b64url(Buffer.concat([pub, await ed(dev.privateKey, pub)]));
  const signed = async (key, text) => text + b64url(await ed(key.privateKey, Buffer.from(text)));
  const lines = ['# Encedo nGINE FW v1.3.0'];
  lines.push(await signed(file1, `0|65000000|0|0|v2|${await header(pub1)}|`));
  lines.push(await signed(file1, `1|65000001|d|0|U|${b64url(Buffer.from('logger:get'))}|`));
  lines.push(await signed(file1, `2|65000002|33|1||${b64url(Uint8Array.of(5, 0, 0, 0))}|`));        // 5 events lost
  lines.push(await signed(file1, `3|65015180|32|0||${b64url(pub2)}|`));                            // day change
  lines.push(await signed(file2, `4|65015180|0|0|v2|${await header(pub2)}|`));
  lines.push(await signed(file2, `5|65015181|34|0|U|${b64url(Buffer.from('0rw'))}|`));
  state.logText = lines.join('\n') + '\n';
  return { dev, file1, file2, pub1, pub2, header, signed };
}

test('verifyLog checks a v2 file line by line and names the first failure', async () => {
  const { file1, file2, signed } = await buildLog();
  const good = await verifyLog(state.loggerKeyB64, state.logText);
  assert.deepEqual(good, { ok: true, lines: 6, headers: 2, rotations: 1, lost: 5, gaps: [] });
  assert.equal((await verifyLog(fromB64(state.loggerKeyB64), state.logText)).ok, true, 'the key as bytes too');
  assert.equal((await verifyLog(state.loggerKeyB64, state.logText.replace(/\n/g, '\r\n'))).ok, true, 'CRLF files too');

  const tampered = state.logText.replace(b64url(Buffer.from('0rw')), b64url(Buffer.from('1rw')));
  assert.deepEqual(await verifyLog(state.loggerKeyB64, tampered), { ok: false, lines: 5, headers: 2, rotations: 1, lost: 5, gaps: [], line: 7, reason: 'signature' });

  // A deleted line: the rest still verifies, the gap is reported and the file is not ok.
  const rows = state.logText.split('\n');
  const deleted = [...rows.slice(0, 3), ...rows.slice(4)].join('\n');
  const r = await verifyLog(state.loggerKeyB64, deleted);
  assert.equal(r.ok, false);
  assert.equal(r.reason, undefined, 'every line that is there verifies');
  assert.deepEqual(r.gaps, [{ after: 1, next: 3 }]);

  assert.equal((await verifyLog(state.loggerKeyB64, rows.slice(2).join('\n'))).reason, 'cut_front', 'a file cut at the front');
  const otherDevice = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
  assert.equal((await verifyLog(b64(await rawPub(otherDevice)), state.logText)).reason, 'header', 'another device key');

  // A second header without the rotation line that announced its key.
  const noRotate = [...rows.slice(0, 4), await signed(file1, `3|65015180|d|0|U||`), ...rows.slice(5)].join('\n');
  assert.equal((await verifyLog(state.loggerKeyB64, noRotate)).reason, 'rotate');
  assert.equal((await verifyLog(state.loggerKeyB64, '# empty\n')).reason, 'no_header');
  assert.equal((await verifyLog(state.loggerKeyB64, rows[0] + '\n0|1|2|3\n')).reason, 'format');
  void file2;
});

test('the logger key is only worth something if the device signed our nonce', async () => {
  await buildLog();
  const hem = mk();
  const token = await hem.authorizePassword('correct horse', 'logger:get');
  const nonce = crypto.getRandomValues(new Uint8Array(32));
  const answer = await hem.getLoggerKey(token, { nonce });
  assert.equal(state.log.at(-1).path, `/dev/api/logger/key/${b64url(nonce)}`, 'the nonce goes in the path, base64url');
  assert.equal(await verifyLoggerKey(answer, nonce), true);
  assert.equal(await verifyLoggerKey(await hem.getLoggerKey(token), nonce), false, 'a nonce of its own choosing proves nothing to us');
  assert.equal(await verifyLoggerKey(await hem.getLoggerKey(token)), true, 'though it is a valid signature');
  assert.equal(await verifyLoggerKey({ ...answer, key: state.spkB64 }, nonce), false, 'another key entirely');
  assert.equal(await verifyLoggerKey({ key: answer.key }), false, 'no proof at all');
  assert.equal(await verifyLoggerKey({ key: state.loggerKeyB64, nonce: state.loggerNonce, nonce_signed: state.loggerNonceSigRaw }), false, 'a signature over the nonce alone (firmware before DEV-519) is not the proof');
  assert.equal(await verifyLoggerKey(undefined), false);
  await assert.rejects(hem.getLoggerKey(token, { nonce: new Uint8Array(16) }), (e) => e.code === 'invalid_arg');
});

test('verifyLogFile proves the key, fetches the file and verifies it', async () => {
  await buildLog();
  const hem = mk();
  const token = await hem.authorizePassword('correct horse', 'logger:get');
  const r = await hem.verifyLogFile(token, '65000000');
  assert.equal(r.ok, true);
  assert.equal(r.keyProven, true);
  assert.equal(r.lines, 6);
  assert.equal(r.text, state.logText);
  const list = await hem.listLogFiles(token, { offset: 2, limit: 50 });
  void list;
  assert.equal(state.log.at(-1).path, '/dev/api/logger/list/2/50');
});

// ---- BIP39 master secret -------------------------------------------------------------

// The official BIP39 English vectors (Trezor test set).
test('listKeys pages by listed, splits the type and skips unreadable records', async () => {
  const hem = mk();
  const token = await hem.authorizePassword('correct horse', 'keymgmt:list');
  const first = await hem.listKeys(token, { limit: 2 });
  assert.equal(state.log.at(-1).path, '/dev/api/keymgmt/list/0/2');
  assert.equal(first.total, 3);
  assert.equal(first.listed, 2);
  assert.deepEqual(first.list.map((k) => k.kid), ['K1', 'K2']);
  assert.equal(first.list[0].label, 'git-signing');
  assert.equal(first.list[0].type, 'ED25519');
  assert.deepEqual(first.list[0].flags, ['ATT', 'PKEY', 'ExDSA']);
  assert.equal(Buffer.from(first.list[0].description).toString(), 'Commits and tags');
  assert.equal(first.list[0].created, 1738454400);
  assert.equal(first.list[1].updated, 1738454402);
  assert.equal(first.list[0].pubkey, null, 'no public key unless asked for');

  const second = await hem.listKeys(token, { offset: first.offset + first.listed, limit: 2, returnPubkey: true });
  assert.equal(state.log.at(-1).path, '/dev/api/keymgmt/list/2/2/pubkey');
  assert.deepEqual(second.list.map((k) => k.kid), ['K3']);
  assert.deepEqual([...second.list[0].pubkey], [7]);
  assert.equal(second.list[0].description, null, 'an empty description is null, not an empty array');

  state.keys[1].broken = true;
  const withHole = await hem.listKeys(token, { limit: 15 });
  assert.equal(withHole.listed, 3, 'the unreadable record takes its slot');
  assert.equal(withHole.invalid, 1);
  assert.deepEqual(withHole.list.map((k) => k.kid), ['K1', 'K3']);
  delete state.keys[1].broken;
});

test('searchKeys anchors the pattern on the base64 text and passes the filters', async () => {
  const hem = mk();
  const token = await hem.authorizePassword('correct horse', 'keymgmt:search');
  const sent = () => state.log.filter((e) => e.path === '/dev/api/keymgmt/search').at(-1).body;
  const enc = b64(Buffer.from('EXTAID'));
  const page = await hem.searchKeys(token, 'EXTAID');
  assert.deepEqual(sent(), { descr: '^' + enc, offset: 0, limit: 15 });
  assert.equal(page.list[0].type, 'ED25519');
  assert.equal(page.listed, 1);
  await hem.searchKeys(token, Buffer.from('EXTAID'), { match: 'suffix', offset: 15, type: 'ED25519', mode: 'ExDSA', returnPubkey: true });
  assert.deepEqual(sent(), { descr: enc + '$', offset: 15, limit: 15, type: 'ED25519', mode: 'ExDSA', return_pubkey: true });
  await hem.searchKeys(null, 'EXTAID', { match: 'contains' });
  assert.equal(sent().descr, enc);
});

test('listKeysAll and searchKeysAll walk every page, so nobody stops at the first 15', async () => {
  const hem = mk();
  const token = await hem.authorizePassword('correct horse', ['keymgmt:list', 'keymgmt:search']);
  const keys = state.keys;
  try {
    state.keys = Array.from({ length: 40 }, (_, i) => ({ kid: `L${i}`, type: 'PKEY,ECDH,CURVE25519', label: `k${i}` }));
    state.keys[16].broken = true;
    const listed = await Array.fromAsync(hem.listKeysAll(token));
    assert.equal(listed.length, 39, 'every readable key of 40, the broken one skipped');
    assert.equal(listed.at(-1).kid, 'L39');
    const listPaths = state.log.filter((e) => e.path.startsWith('/dev/api/keymgmt/list/')).slice(-3).map((e) => e.path);
    assert.deepEqual(listPaths, ['/dev/api/keymgmt/list/0/15', '/dev/api/keymgmt/list/15/15', '/dev/api/keymgmt/list/30/15'],
      'paged on listed (the broken record kept its slot), stopped at total');

    state.matches = Array.from({ length: 20 }, (_, i) => ({ kid: `S${i}`, type: 'PKEY,ECDH,CURVE25519', label: `s${i}` }));
    state.pageCut = 3;                       // pages end early, as with PQC keys and public keys
    const n = state.log.length;
    const found = await Array.fromAsync(hem.searchKeysAll(token, 'ETSEIC:', { returnPubkey: true }));
    assert.deepEqual(found.map((k) => k.kid), state.matches.map((k) => k.kid), 'all 20, in order, across short pages');
    const bodies = state.log.slice(n).filter((e) => e.path === '/dev/api/keymgmt/search').map((e) => e.body);
    assert.deepEqual(bodies.map((b) => b.offset), [0, 3, 6, 9, 12, 15, 18, 20], 'on from offset + listed until an empty page');
    assert.ok(bodies.every((b) => b.limit === 15 && b.return_pubkey === true && b.descr === '^' + b64(Buffer.from('ETSEIC:'))));

    state.matches = [];
    assert.deepEqual(await Array.fromAsync(hem.searchKeysAll(token, 'none')), [], 'nothing found is one request');
  } finally {
    state.keys = keys;
    delete state.matches;
    delete state.pageCut;
  }
});

test('key modes are checked against the type, as the device would', async () => {
  const hem = mk();
  const token = await hem.authorizePassword('correct horse', 'keymgmt:gen');
  const sent = (p = 'create') => state.log.filter((e) => e.path === `/dev/api/keymgmt/${p}`).at(-1).body;

  for (const type of ['ED25519', 'CURVE25519', 'ED448', 'MLKEM768', 'MLDSA65', 'AES256', 'SHA2-256']) {
    await hem.createKeyPair(token, 'k', type);
    assert.deepEqual(Object.keys(sent()).sort(), ['label', 'type'], `${type}: nothing it did not ask for`);
  }
  const ok = [['SECP256R1', 'ECDH,ExDSA'], ['SECP384R1', 'HPKE'], ['SECP256K1', 'ExDSA'], ['ED25519', 'ECDH'],
    ['CURVE25519', 'HPKE'], ['CURVE448', 'ECDH'], ['MLKEM1024', 'HPKE'],
    // DEV-520: ECDH_RAW on every type that agrees keys, with ',ExDSA' where the plain mode takes it
    ['SECP256R1', 'ECDH_RAW'], ['SECP256K1', 'ECDH_RAW,ExDSA'], ['ED25519', 'ECDH_RAW'], ['CURVE25519', 'ECDH_RAW'], ['CURVE448', 'ECDH_RAW']];
  for (const [type, mode] of ok) {
    await hem.createKeyPair(token, 'k', type, { mode });
    assert.equal(sent().mode, mode, `${type} + ${mode}`);
  }
  const bad = [['SECP256K1', 'HPKE'], ['ED25519', 'HPKE'], ['CURVE25519', 'ExDSA'], ['ED448', 'ECDH'], ['MLDSA65', 'HPKE'], ['AES256', 'ECDH'],
    ['CURVE448', 'ECDH_RAW,ExDSA'], ['ED448', 'ECDH_RAW'], ['MLKEM768', 'ECDH_RAW'], ['AES256', 'ECDH_RAW']];
  for (const [type, mode] of bad) {
    await assert.rejects(hem.createKeyPair(token, 'k', type, { mode }), (e) => e.code === 'bad_mode', `${type} + ${mode}`);
    await assert.rejects(hem.deriveKey(token, 'k', type, 'K1', { mode }), (e) => e.code === 'bad_mode');
  }
  await assert.rejects(hem.importPublicKey(token, 'k', 'CURVE25519', new Uint8Array(32), { mode: 'HPKE' }), (e) => e.code === 'bad_mode',
    'a public key needs no HPKE flag to be sealed to');
  for (const mode of ['ECDH_RAW', 'ECDH_RAW,ExDSA']) {
    await assert.rejects(hem.importPublicKey(token, 'k', 'SECP256R1', new Uint8Array(33), { mode }), (e) => e.code === 'bad_mode',
      'the raw secret needs the private key: import refuses ECDH_RAW');
  }
  await hem.deriveKey(token, 'k', 'CURVE448', 'K1', { pubkey: new Uint8Array(56), mode: 'ECDH_RAW' });
  assert.equal(sent('derive').mode, 'ECDH_RAW', 'derive takes ECDH_RAW too');

  const created = await hem.createKeyPair(token, 'signing', 'ED25519', { descr: 'git', returnPubkey: true });
  assert.deepEqual(sent(), { type: 'ED25519', label: 'signing', descr: b64(Buffer.from('git')), return_pubkey: true });
  assert.equal(created.kid, 'NEW1');
  assert.equal(created.type, 'ED25519');
  assert.deepEqual([...created.pubkey], [1, 2, 3]);

  await hem.deriveKey(token, 'tenant-7', 'AES256', 'K1', { hkdfSalt: 'tenant-7' });
  assert.deepEqual(sent('derive'), { type: 'AES256', label: 'tenant-7', kid: 'K1', hkdf_salt: b64(Buffer.from('tenant-7')) }, 'an HMAC parent: no peer');
  await hem.deriveKey(token, 'wg', 'CURVE25519', 'K2', { pubkey: new Uint8Array(32) });
  assert.equal(sent('derive').pubkey, b64(new Uint8Array(32)));

  await hem.importPublicKey(token, 'bob', 'ED25519', new Uint8Array([5, 6]), { descr: new Uint8Array([1]) });
  assert.deepEqual(sent('import'), { type: 'ED25519', label: 'bob', pubkey: b64([5, 6]), descr: b64([1]) });

  const info = await hem.getKeyPublicInfo(token, 'a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1');
  assert.equal(info.kid, 'a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1');
  assert.equal(info.type, 'ED25519');
  assert.deepEqual([...info.pubkey], [9, 9]);
});

test('verify endpoints answer 200 either way: the SDK reads verified', async () => {
  const hem = mk();
  const token = await hem.authorizePassword('correct horse', 'keymgmt:use:00112233445566778899aabbccddeeff');
  const kid = '00112233445566778899aabbccddeeff';
  const good = Buffer.from('good'), bad = Buffer.from('bad');
  assert.equal(await hem.exdsaVerify(token, kid, good, new Uint8Array(64)), true);
  assert.equal(await hem.exdsaVerify(token, kid, bad, new Uint8Array(64)), false, 'an invalid signature is false, not true');
  assert.equal(await hem.hmacVerify(token, kid, good, new Uint8Array(32)), true);
  assert.equal(await hem.hmacVerify(token, kid, bad, new Uint8Array(32)), false);
  assert.equal(await hem.mldsaVerify(token, kid, good, new Uint8Array(4)), true);
  assert.equal(await hem.mldsaVerify(token, kid, bad, new Uint8Array(4)), false);
});

test('the HKDF fields of a peer-key cipher are hkdf_ctx / hkdf_salt, checked before sending', async () => {
  const hem = mk();
  const kid = '00112233445566778899aabbccddeeff';
  const token = await hem.authorizePassword('correct horse', `keymgmt:use:${kid}`);
  await hem.cipherEncrypt(token, kid, Buffer.from('hi'), 'AES256-GCM', { pubkey: new Uint8Array(32), hkdfCtx: 'files:v1', hkdfSalt: new Uint8Array([1, 2]) });
  const sent = state.log.filter((e) => e.path === '/dev/api/crypto/cipher/encrypt').at(-1).body;
  assert.equal(sent.hkdf_ctx, b64(Buffer.from('files:v1')));
  assert.equal(sent.hkdf_salt, b64([1, 2]));
  assert.equal('ctx' in sent, false);
  await assert.rejects(hem.cipherEncrypt(token, kid, Buffer.from('hi'), 'AES256-GCM', { hkdfCtx: 'encedo-wrap:v1:' }), (e) => e.code === 'invalid_arg');
  await assert.rejects(hem.cipherEncrypt(token, kid, Buffer.from('hi'), 'AES256-GCM', { hkdfSalt: new Uint8Array(129) }), (e) => e.code === 'invalid_arg');
});

test('a raw ECDH secret is as long as the curve makes it; the peer is extKid or pubkey, as in deriveKey', async () => {
  const hem = mk();
  const kid = '00112233445566778899aabbccddeeff';
  const peerKid = 'ffeeddccbbaa99887766554433221100';
  const token = await hem.authorizePassword('correct horse', `keymgmt:use:${kid}`);
  const sent = () => state.log.filter((e) => e.path === '/dev/api/crypto/ecdh').at(-1).body;
  assert.equal((await hem.ecdh(token, kid, { extKid: peerKid })).length, 48, 'P-384');
  assert.deepEqual(sent(), { kid, ext_kid: peerKid });
  await hem.ecdh(token, kid, { pubkey: new Uint8Array(32), alg: 'HKDF-SHA2-256', hkdfSalt: new Uint8Array([1]), hkdfCtx: 'wg:v1', hkdfLen: 64 });
  assert.deepEqual(sent(), { kid, pubkey: b64(new Uint8Array(32)), alg: 'HKDF-SHA2-256', hkdf_salt: b64([1]), hkdf_ctx: b64(Buffer.from('wg:v1')), hkdf_len: 64 });
  await hem.ecdh(token, kid, { pubkey: new Uint8Array(32), alg: 'SHA2-256', hkdfCtx: 'ignored' });
  assert.deepEqual(sent(), { kid, pubkey: b64(new Uint8Array(32)), alg: 'SHA2-256' }, 'HKDF fields only with an HKDF-* alg');

  const n = state.log.length;
  const refused = (p, why) => assert.rejects(p, (e) => e.code === 'invalid_arg', why);
  await refused(hem.ecdh(token, kid, {}), 'no peer: ecdh has no meaning without one');
  await refused(hem.ecdh(token, kid), 'no options at all');
  await refused(hem.ecdh(token, kid, { extKid: peerKid, pubkey: new Uint8Array(32) }), 'both peers');
  await refused(hem.ecdh(token, kid, { pubkey: b64(new Uint8Array(32)) }), 'a base64 string is not key bytes');
  await refused(hem.ecdh(token, kid, { extKid: 'not-a-kid' }), 'extKid is 32 hex');
  await refused(hem.ecdh(token, kid, { pubkey: new Uint8Array(32), alg: 'HKDF-SHA2-256', hkdfLen: 15 }), 'hkdfLen below 16');
  await refused(hem.ecdh(token, kid, { pubkey: new Uint8Array(32), alg: 'HKDF-SHA2-256', hkdfLen: 16.5 }), 'hkdfLen a fraction');
  await refused(hem.ecdh(token, kid, { pubkey: new Uint8Array(32), alg: 'HKDF-SHA2-256', hkdfCtx: 'encedo-x' }), 'reserved context');
  await refused(hem.ecdh(token, kid, new Uint8Array(32)), 'the 1.3 positional peer (bytes)');
  await refused(hem.ecdh(token, kid, peerKid), 'the 1.3 positional peer (a KID)');
  await refused(hem.ecdh(token, kid, peerKid, { alg: 'SHA2-256' }), 'the 1.3 positional peer with options');
  assert.equal(state.log.length, n, 'every refusal before a request');

  const [enc, mac] = await hem.ecdhHkdf(token, kid, { pubkey: new Uint8Array(32), items: [{ hkdfCtx: 'enc', hkdfLen: 32 }, { hkdfCtx: 'mac' }] });
  assert.equal(sent().alg, 'HKDF-SHA2-256', 'the default hash');
  assert.deepEqual(sent().hkdf_args, [{ hkdf_ctx: b64(Buffer.from('enc')), hkdf_len: 32 }, { hkdf_ctx: b64(Buffer.from('mac')) }]);
  assert.deepEqual([...enc], [1]);
  assert.deepEqual([...mac], [2]);
  await hem.ecdhHkdf(token, kid, { extKid: peerKid, alg: 'HKDF-SHA2-512', items: [{}] });
  assert.equal(sent().ext_kid, peerKid);
  assert.equal(sent().alg, 'HKDF-SHA2-512');
  const m = state.log.length;
  await refused(hem.ecdhHkdf(token, kid, { pubkey: new Uint8Array(32), items: [] }), 'no items');
  await refused(hem.ecdhHkdf(token, kid, { pubkey: new Uint8Array(32), items: Array(9).fill({}) }), 'nine items');
  await refused(hem.ecdhHkdf(token, kid, { pubkey: new Uint8Array(32), alg: 'SHA2-256', items: [{}] }), 'not an HKDF alg');
  await refused(hem.ecdhHkdf(token, kid, { items: [{}] }), 'no peer');
  await refused(hem.ecdhHkdf(token, kid, { pubkey: new Uint8Array(32), items: [{ hkdfLen: 200 }] }), 'an item over 128');
  await refused(hem.ecdhHkdf(token, kid, new Uint8Array(32), 'HKDF-SHA2-256', [{}]), 'the 1.3 positional form');
  assert.equal(state.log.length, m, 'every refusal before a request');
});

test('a call in an older positional form throws instead of running with defaults', async () => {
  const hem = mk();
  const kid = '00112233445566778899aabbccddeeff';
  const token = await hem.authorizePassword('correct horse', `keymgmt:use:${kid}`);
  const n = state.log.length;
  const refused = (p, why) => assert.rejects(p, (e) => e.code === 'invalid_arg' && /MIGRATION/.test(e.message), why);
  await refused(hem.authorizePassword('correct horse', 'keymgmt:list', 900), 'expSeconds positionally would have become 300');
  await refused(hem.authorizePassword('correct horse', 'keymgmt:list', 900, { remember: false }), 'expSeconds before the options');
  await refused(hem.authorizeMaster('a b c', 'x', 300), 'authorizeMaster likewise');
  await refused(hem.exdsaSign(token, kid, 'm', 'SHA256WithECDSA'), 'alg positionally would have signed Ed25519');
  await refused(hem.exdsaVerify(token, kid, 'm', new Uint8Array(64), 'Ed25519'), 'exdsaVerify likewise');
  await refused(hem.hmacHash(token, kid, 'm', null, { extKid: kid }), 'hmacHash with alg before the options');
  await refused(hem.hmacVerify(token, kid, 'm', new Uint8Array(32), 'SHA2-256'), 'hmacVerify likewise');
  await refused(hem.xwingEncaps(token, kid, kid), 'xwingEncaps with a positional extKid');
  await refused(hem.xwingDecaps(token, kid, kid, new Uint8Array(1120)), 'xwingDecaps likewise');
  assert.equal(state.log.length, n, 'nothing reached the device');
  // The new forms with nothing optional still work.
  assert.ok(await hem.authorizePassword(null, 'keymgmt:gen'));
  assert.ok(await hem.authorizePassword(null, 'keymgmt:list', null), 'null options are no options');
});

test('signatures take bytes or text, a context as bytes, and deterministic ECDSA', async () => {
  const hem = mk();
  const kid = '00112233445566778899aabbccddeeff';
  const token = await hem.authorizePassword('correct horse', `keymgmt:use:${kid}`);
  const sent = (p) => state.log.filter((e) => e.path === `/dev/api/crypto/${p}`).at(-1).body;
  assert.deepEqual([...await hem.exdsaSign(token, kid, 'hello')], [7, 7]);
  assert.deepEqual(sent('exdsa/sign'), { kid, alg: 'Ed25519', msg: b64(Buffer.from('hello')) });
  await hem.exdsaSign(token, kid, new Uint8Array(32), { alg: 'ECDSA', det: true });
  assert.deepEqual(sent('exdsa/sign'), { kid, alg: 'ECDSA', msg: b64(new Uint8Array(32)), det: true });
  await hem.exdsaSign(token, kid, 'x', { alg: 'Ed25519ctx', ctx: 'app' });
  assert.equal(sent('exdsa/sign').ctx, b64(Buffer.from('app')), 'the context is encoded here, not by the caller');
  await hem.exdsaVerify(token, kid, 'good', new Uint8Array(64), { alg: 'Ed25519ctx', ctx: 'app' });
  assert.equal(sent('exdsa/verify').ctx, b64(Buffer.from('app')));

  await hem.mldsaSign(token, kid, new Uint8Array(64), { mode: 'ML-DSA-mu' });
  assert.deepEqual(sent('pqc/mldsa/sign'), { kid, msg: b64(new Uint8Array(64)), mode: 'ML-DSA-mu' });
  assert.equal(await hem.mldsaVerify(token, kid, 'good', new Uint8Array(4), { ctx: 'c', mode: 'ML-DSA' }), true);
  assert.deepEqual(sent('pqc/mldsa/verify'), { kid, msg: b64(Buffer.from('good')), sign: b64(new Uint8Array(4)), ctx: b64(Buffer.from('c')), mode: 'ML-DSA' });

  await hem.cipherWrap(token, kid, new Uint8Array(32), { alg: 'AES128', pubkey: new Uint8Array(32), hkdfCtx: 'psk' });
  assert.deepEqual(sent('cipher/wrap'), { kid, msg: b64(new Uint8Array(32)), alg: 'AES128', pubkey: b64(new Uint8Array(32)), hkdf_ctx: b64(Buffer.from('psk')) });
  await hem.cipherWrap(token, kid, new Uint8Array(32));
  assert.deepEqual(sent('cipher/wrap'), { kid, msg: b64(new Uint8Array(32)) }, 'AES256 by default, the device\'s');
  await assert.rejects(hem.hmacHash(token, kid, 'x', { alg: 'SHA2-256', pubkey: b64(new Uint8Array(32)) }), (e) => e.code === 'invalid_arg', 'a peer key is bytes');
});

test('one token for several scopes, cached for each of them', async () => {
  const hem = mk();
  const a = 'keymgmt:use:00112233445566778899aabbccddeeff', b = 'keymgmt:use:ffeeddccbbaa99887766554433221100';
  const before = state.log.length;
  const token = await hem.authorizePassword('correct horse', [a, b]);
  assert.deepEqual(jwtParse(token).scope, [a, b], 'the array goes to the device as an array');
  assert.equal(await hem.authorizePassword(null, b), token, 'a later single scope reuses it');
  assert.equal(await hem.authorizePassword(null, [b, a]), token, 'in any order');
  assert.equal(state.log.length - before, 2, 'one challenge and one exchange in all');
  assert.deepEqual(hem.tokens.map((t) => t.scope), [[a, b]]);

  const withCtx = await hem.authorizePassword(null, a, { ctx: 'job-7' });
  assert.notEqual(withCtx, token, 'a token with another ctx is another token');
  assert.equal(jwtParse(withCtx).ctx, 'job-7');
  for (const bad of [[], Array(9).fill(a).map((s, i) => s + i), [a, a], ['storage:disk0', 'storage:disk1:rw']]) {
    await assert.rejects(hem.authorizePassword(null, bad), (e) => e.code === 'invalid_arg', JSON.stringify(bad));
  }
});

test('attestation with our nonce, a disk unlocked read-only, and the init token cached', async () => {
  const hem = mk();
  const token = await hem.authorizePassword('correct horse', 'storage:disk0:rw');
  const nonce = crypto.getRandomValues(new Uint8Array(32));
  await hem.getAttestation(token, { nonce });
  assert.equal(state.log.at(-1).path, `/dev/api/system/config/attestation/${b64url(nonce)}`);
  await assert.rejects(hem.getAttestation(token, { nonce: new Uint8Array(8) }), (e) => e.code === 'invalid_arg');
  await hem.unlockStorage(token, { mode: 'ro' });
  assert.equal(state.log.at(-1).path, '/dev/api/storage/unlock/ro');
  await hem.unlockStorage(token);
  assert.equal(state.log.at(-1).path, '/dev/api/storage/unlock');
  await assert.rejects(hem.unlockStorage(token, { mode: 'x' }), (e) => e.code === 'invalid_arg');
});

test('X-Wing and HPKE: two keys under one token, or a recipient outside the HEM', async () => {
  const hem = mk();
  const m = '00112233445566778899aabbccddeeff', x = 'ffeeddccbbaa99887766554433221100';
  const token = await hem.authorizePassword('correct horse', [`keymgmt:use:${m}`, `keymgmt:use:${x}`]);
  const sent = (p) => state.log.filter((e) => e.path === `/dev/api/crypto/${p}`).at(-1).body;
  const { alg, ss, ct } = await hem.xwingEncaps(token, m, { extKid: x });
  assert.equal(alg, 'X-Wing');
  assert.equal(ss.length, 32);
  assert.equal(ct.length, 1120);
  assert.deepEqual(sent('pqc/xwing/encaps'), { kid: m, ext_kid: x });
  assert.equal((await hem.xwingDecaps(token, m, ct, { extKid: x })).length, 32);
  assert.deepEqual(sent('pqc/xwing/decaps'), { kid: m, ext_kid: x, ct: b64(ct) });

  const sealed = await hem.hpkeSeal(token, { kid: m, extKid: x }, 'secret', { info: 'app:v1', aead: 'CHACHA20-POLY1305' });
  assert.deepEqual(sent('hpke/seal'), { kid: m, ext_kid: x, aead: 'CHACHA20-POLY1305', info: b64(Buffer.from('app:v1')), msg: b64(Buffer.from('secret')) });
  assert.equal(sealed.suite, '647a-0001-0003');
  assert.deepEqual([...sealed.enc], [1, 2]);
  await hem.hpkeSeal(token, { pubkey: new Uint8Array(32), kem: 'DHKEM-X25519' }, new Uint8Array([9]));
  assert.deepEqual(sent('hpke/seal'), { pubkey: b64(new Uint8Array(32)), kem: 'DHKEM-X25519', msg: b64([9]) });
  await assert.rejects(hem.hpkeSeal(token, { pubkey: b64(new Uint8Array(32)), kem: 'DHKEM-X25519' }, 'x'), (e) => e.code === 'invalid_arg');

  const plain = await hem.hpkeOpen(token, m, sealed.enc, sealed.ct, { extKid: x, info: 'app:v1', aead: 'CHACHA20-POLY1305' });
  assert.equal(Buffer.from(plain).toString(), 'opened');
  assert.deepEqual(sent('hpke/open'), { kid: m, ext_kid: x, aead: 'CHACHA20-POLY1305', info: b64(Buffer.from('app:v1')), enc: b64(sealed.enc), ct: b64(sealed.ct) });
});

test('kdf, one-time passwords and random bytes', async () => {
  const hem = mk();
  const kid = '00112233445566778899aabbccddeeff';
  const token = await hem.authorizePassword('correct horse', `keymgmt:use:${kid}`);
  const sent = (p) => state.log.filter((e) => e.path === `/dev/api/crypto/${p}`).at(-1).body;
  assert.equal((await hem.kdf(token, kid, 'HKDF', 32, { salt: 'tenant-7', info: 'enc' })).length, 32);
  assert.deepEqual(sent('kdf'), { kid, alg: 'HKDF', len: 32, salt: b64(Buffer.from('tenant-7')), info: b64(Buffer.from('enc')) });
  await hem.kdf(token, kid, 'SP800-108', 16, { info: new Uint8Array([1, 0, 2]) });
  assert.deepEqual(sent('kdf'), { kid, alg: 'SP800-108', len: 16, info: b64([1, 0, 2]) });
  await assert.rejects(hem.kdf(token, kid, 'SP800-108', 16, { salt: 's' }), (e) => e.code === 'invalid_arg');

  assert.deepEqual(await hem.otp(token, kid), { code: '287082', step: 1 });
  assert.deepEqual(sent('hmac/otp'), { kid, mode: 'TOTP' });
  await hem.otp(token, kid, { mode: 'HOTP', counter: 5, digits: 8 });
  assert.deepEqual(sent('hmac/otp'), { kid, mode: 'HOTP', digits: 8, counter: 5 });
  await assert.rejects(hem.otp(token, kid, { mode: 'HOTP' }), (e) => e.code === 'invalid_arg', 'HOTP needs a counter');
  await assert.rejects(hem.otp(token, kid, { counter: 1 }), (e) => e.code === 'invalid_arg', 'a counter is not TOTP');
  assert.deepEqual(await hem.otpVerify(token, kid, '287082', { window: 2 }), { verified: true, step: 59321047 });
  assert.deepEqual(sent('hmac/otp'), { kid, mode: 'TOTP', code: '287082', window: 2 });
  assert.deepEqual(await hem.otpVerify(token, kid, '000000'), { verified: false });

  assert.equal((await hem.random(token, 64)).length, 64);
  assert.equal(state.log.at(-1).path, '/dev/api/crypto/random/64');
  await assert.rejects(hem.random(token, 9000), (e) => e.code === 'invalid_arg');
});

test('defrag: a dry run, then a start that says whether the device restarts', async () => {
  const hem = mk();
  const token = await hem.authorizePassword('correct horse', 'system:config');
  const report = await hem.defragCheck(token);
  assert.equal(report.reclaimable, true);
  state.defragStatus = 202;
  assert.deepEqual(await hem.defragStart(token), { started: true, report });
  state.defragStatus = 200;
  assert.equal((await hem.defragStart(token)).started, false, 'nothing to reclaim: nothing written');
  state.defragStatus = 409;
  await assert.rejects(hem.defragStart(token), (e) => e.code === 'http_409' && e.data.invalid === 0, 'unreadable records: the report rides on the error');
});

test('bootstrap of a device out of the box: tls, and the EPA attestation key', async () => {
  const hem = mk();
  const { csr } = await hem.bootstrap({ att: { seed: new Uint8Array(32).fill(7), epoch: 0 } });
  assert.deepEqual([...csr], [0x30, 0x82]);
  const sent = state.log.at(-1);
  assert.equal(sent.auth, null, 'no token before personalisation');
  assert.deepEqual(sent.body, { att: { seed: b64(new Uint8Array(32).fill(7)), epoch: 0 } });
  assert.deepEqual(await hem.bootstrap({ tls: { pkey: 'K', crt: 'C' } }), { csr: null, match: null });
  const withCrt = await hem.bootstrap({ att: { seed: new Uint8Array(32).fill(7), epoch: 1, crt: new Uint8Array([0x30, 0x01]) } });
  assert.equal(withCrt.match, true);
  assert.equal(state.log.at(-1).body.att.crt, b64([0x30, 0x01]));
  assert.equal((await hem.bootstrap({ att: { seed: new Uint8Array(32).fill(7), epoch: 1, crt: new Uint8Array([0x30, 0x02]) } })).match, false);
  assert.equal((await hem.bootstrap({ att: { seed: new Uint8Array(32).fill(7), epoch: 1 } })).match, null, 'no crt, no match');
  await assert.rejects(hem.bootstrap({ att: { seed: new Uint8Array(32), epoch: 0, crt: new Uint8Array(2049) } }), (e) => e.code === 'invalid_arg');
  await assert.rejects(hem.bootstrap({ att: { seed: new Uint8Array(16), epoch: 0 } }), (e) => e.code === 'invalid_arg');
  await assert.rejects(hem.bootstrap({}), (e) => e.code === 'invalid_arg');
});

// ---- attestation -------------------------------------------------------------------
// Tokens built the way the firmware builds them (api_system.c attestation_jwt_sign,
// hem_pop_*), signed with the device key of a TEST PKI (test/attest-test-pki.json).
const mockLog = () => state.log;   // the tests below name their own `state` (the verifier's)
const PKI = JSON.parse(readFileSync(new URL('./attest-test-pki.json', import.meta.url), 'utf8'));
const u16 = (b) => Buffer.concat([Buffer.from([b.length >> 8, b.length & 0xff]), Buffer.from(b)]);
const uuid4 = () => { const h = Buffer.from(crypto.getRandomValues(new Uint8Array(16))).toString('hex'); return `${h.slice(0, 8)}-${h.slice(8, 12)}-4${h.slice(13, 16)}-a${h.slice(17, 20)}-${h.slice(20, 32)}`; };

async function deviceToken({ state, key = null, pop = null, tamper = null, iat = Math.floor(Date.now() / 1000) }) {
  const priv = await crypto.subtle.importKey('pkcs8', Buffer.from(PKI.devicePkcs8, 'base64'), { name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign']);
  const jwk = await crypto.subtle.exportKey('jwk', priv);
  const point = Buffer.concat([Buffer.from([4]), Buffer.from(jwk.x, 'base64url'), Buffer.from(jwk.y, 'base64url')]);
  const header = { alg: 'ES256', typ: 'encedo-attest+jwt', kid: nodeCrypto.createHash('sha1').update(point).digest('hex'), jwk: { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y } };
  const body = { iss: 'https://attest.encedo.com', aud: state.aud, iat, exp: iat + 300, nonce: b64(state.nonce), jti: uuid4(),
    device: { hwv: 'PPA rev 2.2', fwv: 'Encedo nGINE FW v1.3.0', blv: 'bl', assurance: 'hard', cc_mode: 0, policy: [] } };
  if (key) body.key = key;
  if (pop) body.pop = pop;
  if (tamper) tamper(body);
  const input = `${b64url(Buffer.from(JSON.stringify(header)))}.${b64url(Buffer.from(JSON.stringify(body)))}`;
  const sig = new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, priv, Buffer.from(input)));
  return { jwt: `${input}.${b64url(sig)}`, point: new Uint8Array(point) };
}

test('Attest.prepare / hem.attest / Attest.verify: the token and a signature PoP', async () => {
  const { request, state } = await Attest.prepare({ aud: 'bank-7', kid: '00112233445566778899AABBCCDDEEFF', includeMetadata: true, pop: 'sig' });
  assert.equal(request.nonce.length, 32);
  const hem = mk();
  const token = await hem.authorizePassword('correct horse', 'keymgmt:use:00112233445566778899AABBCCDDEEFF');
  await hem.attest(token, request);
  assert.deepEqual(mockLog().at(-1).body, { nonce: b64(request.nonce), aud: 'bank-7', kid: '00112233445566778899AABBCCDDEEFF', include_metadata: true, pop_args: {} });

  // Ed25519 key, pure EdDSA over prefix | aud | pubkey | nonce
  const ed = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
  const edPub = new Uint8Array(await crypto.subtle.exportKey('raw', ed.publicKey));
  const canon = Buffer.concat([u16(Buffer.from('encedo-attest-pop:v1:sig')), u16(Buffer.from('bank-7')), u16(edPub), u16(state.nonce)]);
  const edSig = new Uint8Array(await crypto.subtle.sign({ name: 'Ed25519' }, ed.privateKey, canon));
  const key = { kid: '00112233445566778899aabbccddeeff', type: 'ED25519', modes: ['ExDSA'], pubkey: { primary: b64(edPub) } };
  const { jwt, point } = await deviceToken({ state, key, pop: { signature: b64(edSig) } });

  const r = await Attest.verify(jwt, state);
  assert.deepEqual(r.failed, []);
  assert.equal(r.ok, true);
  assert.deepEqual(r.pop, { method: 'signature', result: 'ok' });
  assert.equal(r.expired, false);
  assert.deepEqual(r.point, point);
  assert.equal(r.skid, nodeCrypto.createHash('sha1').update(point).digest('hex'));
  assert.equal((await Attest.verify({ attestation: jwt }, state)).ok, true, 'the device reply works as well');
  assert.equal((await Attest.verify(jwt)).ok, true, 'without a state: the token for itself');

  const other = await Attest.prepare({ aud: 'bank-7', kid: key.kid, pop: 'sig' });
  assert.deepEqual((await Attest.verify(jwt, other.state)).failed, ['nonce', 'pop'], 'another challenge: wrong nonce, and the PoP covers the nonce');
  const forged = await deviceToken({ state, key, pop: { signature: b64(edSig) }, tamper: (b) => { b.aud = 'bank-8'; } });
  assert.deepEqual((await Attest.verify(forged.jwt, state)).failed, ['aud'], 'the PoP is over our aud, which the device signed');
  const parts = jwt.split('.');
  const resigned = `${parts[0]}.${b64url(Buffer.from(JSON.stringify({ ...JSON.parse(Buffer.from(parts[1], 'base64url')), aud: 'x' })))}.${parts[2]}`;
  assert.ok((await Attest.verify(resigned)).failed.includes('signature'), 'a changed body breaks the device signature');
  const old = await deviceToken({ state, key, pop: { signature: b64(edSig) }, iat: Math.floor(Date.now() / 1000) - 3600 });
  const late = await Attest.verify(old.jwt, state);
  assert.equal(late.ok, true);
  assert.equal(late.expired, true, 'expired is reported, not failed');
});

test('Attest.verify: the login context (auth block, DEV-511)', async () => {
  const { state } = await Attest.prepare({ aud: 'oidc' });
  const now = Math.floor(Date.now() / 1000);
  const withAuth = (auth) => deviceToken({ state, iat: now, tamper: (b) => { b.auth = auth; } }).then((t) => t.jwt);

  const pwd = await Attest.verify(await withAuth({ v: 1, iat: now - 4, age: 4, mth: 'pwd', org: 'https://op.example', tts: true }), state);
  assert.deepEqual(pwd.failed, []);
  assert.deepEqual(pwd.auth, { method: 'pwd', iat: now - 4, age: 4, authTime: now - 4, org: 'https://op.example', actx: null, akid: null, trustedTime: true, ctx: null, exp: null, left: null });

  const actx = { v: 1, lock: 'bio+pin', uva: 12, aos: 'android', app: '2.0.34', hw: true, uvm: 'bio' };
  const ext = await Attest.verify(await withAuth({ v: 1, iat: now - 30, age: 25, mth: 'ext', akid: '00112233445566778899AABBCCDDEEFF', actx, org: 'https://op.example', tts: false }), state,
    { requireAuth: true, org: 'https://op.example', maxAge: 60 });
  assert.deepEqual(ext.failed, []);
  assert.equal(ext.auth.akid, '00112233445566778899aabbccddeeff');
  assert.deepEqual(ext.auth.actx, actx, 'the app context as the device copied it');
  assert.equal(ext.auth.authTime, now - 25, 'from age, not from the token iat');

  const phish = await Attest.verify(await withAuth({ v: 1, iat: now, age: 0, mth: 'pwd', org: 'https://evil.example', tts: true }), state, { org: 'https://op.example' });
  assert.deepEqual(phish.failed, ['org']);
  const noOrg = await Attest.verify(await withAuth({ v: 1, iat: now, age: 0, mth: 'pwd', tts: true }), state, { org: 'https://op.example' });
  assert.deepEqual(noOrg.failed, ['org'], 'no Origin at the login: not ours either');
  const old = await Attest.verify(await withAuth({ v: 1, iat: now - 900, age: 900, mth: 'pwd', tts: true }), state, { maxAge: 300 });
  assert.deepEqual(old.failed, ['age']);

  const none = await deviceToken({ state });
  assert.deepEqual((await Attest.verify(none.jwt, state)).failed, [], 'no block, nothing asked: fine');
  assert.equal((await Attest.verify(none.jwt, state)).auth, null);
  assert.deepEqual((await Attest.verify(none.jwt, state, { requireAuth: true })).failed, ['auth']);
  assert.deepEqual((await Attest.verify(none.jwt, state, { maxAge: 60 })).failed, ['age']);

  for (const bad of [
    { v: 2, iat: now, age: 0, mth: 'pwd', tts: true },
    { v: 1, iat: now, age: -1, mth: 'pwd', tts: true },
    { v: 1, iat: now, age: 0, mth: 'bio', tts: true },
    { v: 1, iat: now, age: 0, mth: 'pwd' },
    { v: 1, iat: now, age: 0, mth: 'ext', tts: true },
    { v: 1, iat: now, age: 0, mth: 'ext', akid: 'zz', tts: true },
    { v: 1, iat: now, age: 0, mth: 'pwd', akid: '00112233445566778899aabbccddeeff', tts: true },
    { v: 1, iat: now, age: 0, mth: 'ext', akid: '00112233445566778899aabbccddeeff', actx: 'bio', tts: true },
    'auth',
  ]) {
    const r = await Attest.verify(await withAuth(bad), state);
    assert.deepEqual(r.failed, ['auth'], JSON.stringify(bad));
    assert.equal(r.auth, null);
  }
});

// A runtime without some WebCrypto algorithms (a browser): the SDK must say 'unsupported', not fail.
async function withoutAlgs(names, fn) {
  const s = crypto.subtle;
  const saved = { importKey: s.importKey, generateKey: s.generateKey, encapsulateBits: s.encapsulateBits };
  const name = (a) => (typeof a === 'string' ? a : a?.name);
  const refuse = () => { throw new DOMException('Unrecognized algorithm name', 'NotSupportedError'); };
  s.importKey = function (fmt, data, alg, ...rest) { if (names.includes(name(alg))) refuse(); return saved.importKey.call(this, fmt, data, alg, ...rest); };
  s.generateKey = function (alg, ...rest) { if (names.includes(name(alg))) refuse(); return saved.generateKey.call(this, alg, ...rest); };
  if (names.some((n) => n.startsWith('ML-KEM'))) s.encapsulateBits = undefined;
  try { return await fn(); } finally { delete s.importKey; delete s.generateKey; delete s.encapsulateBits; }
}

test('Attest.verify: signature PoP of every key type that signs (NIST, secp256k1, Ed25519, Ed448, ML-DSA)', async () => {
  const sign = async (type, canonOf) => {
    if (type.startsWith('SECP')) {
      const crv = { SECP256R1: 'P-256', SECP384R1: 'P-384', SECP521R1: 'P-521', SECP256K1: 'secp256k1' }[type];
      const hash = { SECP256R1: 'sha256', SECP384R1: 'sha384', SECP521R1: 'sha512', SECP256K1: 'sha256' }[type];
      const kp = nodeCrypto.generateKeyPairSync('ec', { namedCurve: crv });
      const jwk = kp.publicKey.export({ format: 'jwk' });
      const y = Buffer.from(jwk.y, 'base64url');
      const pub = Buffer.concat([Buffer.from([2 | (y[y.length - 1] & 1)]), Buffer.from(jwk.x, 'base64url')]);
      return { pub, sig: nodeCrypto.sign(hash, canonOf(pub), { key: kp.privateKey, dsaEncoding: 'ieee-p1363' }) };
    }
    const name = { ED25519: 'Ed25519', ED448: 'Ed448', MLDSA44: 'ML-DSA-44', MLDSA65: 'ML-DSA-65', MLDSA87: 'ML-DSA-87' }[type];
    const k = await crypto.subtle.generateKey({ name }, true, ['sign', 'verify']);
    const pub = new Uint8Array(await crypto.subtle.exportKey(name.startsWith('ML') ? 'raw-public' : 'raw', k.publicKey));
    return { pub, sig: new Uint8Array(await crypto.subtle.sign({ name }, k.privateKey, canonOf(pub))) };
  };
  for (const type of ['SECP256R1', 'SECP384R1', 'SECP521R1', 'SECP256K1', 'ED25519', 'ED448', 'MLDSA44', 'MLDSA65', 'MLDSA87']) {
    const { state } = await Attest.prepare({ aud: 'a', kid: '00112233445566778899aabbccddeeff', pop: 'sig' });
    const canonOf = (pub) => Buffer.concat([u16(Buffer.from('encedo-attest-pop:v1:sig')), u16(Buffer.from('a')), u16(pub), u16(state.nonce)]);
    const { pub, sig } = await sign(type, canonOf);
    const key = { kid: state.kid, type, modes: ['ExDSA'], pubkey: { primary: b64(pub) } };
    const { jwt } = await deviceToken({ state, key, pop: { signature: b64(sig) } });
    const r = await Attest.verify(jwt, state);
    assert.deepEqual(r.pop, { method: 'signature', result: 'ok' }, type);
    assert.equal(r.ok, true, type);
    if (type === 'MLDSA65' || type === 'ED448') {
      // a browser has neither: not checked here is not ok
      const r2 = await withoutAlgs(['ML-DSA-65', 'Ed448'], () => Attest.verify(jwt, state));
      assert.deepEqual(r2.pop, { method: 'signature', result: 'unsupported' }, type);
      assert.deepEqual(r2.failed, ['pop_unsupported'], 'not checked is not ok');
    }
    sig[sig.length >> 1] ^= 1;
    assert.deepEqual((await Attest.verify((await deviceToken({ state, key, pop: { signature: b64(sig) } })).jwt, state)).pop.result, 'fail', `${type}: a changed signature`);
  }
  // a key whose public part is not a point fails the PoP, verify does not throw
  const { state } = await Attest.prepare({ aud: 'a', kid: '00112233445566778899aabbccddeeff', pop: 'sig' });
  const key = { kid: state.kid, type: 'SECP256K1', modes: ['ExDSA'], pubkey: { primary: b64(Buffer.concat([Buffer.from([2]), Buffer.alloc(32, 0xff)])) } };
  assert.deepEqual((await Attest.verify((await deviceToken({ state, key, pop: { signature: b64(new Uint8Array(64)) } })).jwt, state)).pop.result, 'fail');
});

test('Attest.verify: ECDH-MAC PoP of every key type that agrees (NIST, secp256k1, X25519, X448)', async () => {
  for (const type of ['CURVE25519', 'CURVE448', 'SECP256R1', 'SECP384R1', 'SECP521R1', 'SECP256K1']) {
    const { request, state } = await Attest.prepare({ aud: 'vpn', kid: '00112233445566778899aabbccddeeff', pop: 'ecdh', type });
    assert.deepEqual(request.popArgs.verifierEphPub, state.ephPub);
    // The device side, by node:crypto: its key pair, the shared secret with our ephemeral key, the MAC.
    let devPub, ss;
    if (type === 'CURVE25519' || type === 'CURVE448') {
      const [alg, spki, n] = type === 'CURVE25519' ? ['x25519', '302a300506032b656e032100', 32] : ['x448', '3042300506032b656f033900', 56];
      const kp = nodeCrypto.generateKeyPairSync(alg);
      devPub = kp.publicKey.export({ format: 'der', type: 'spki' }).subarray(-n);
      assert.equal(state.ephPub.length, n);
      const eph = nodeCrypto.createPublicKey({ key: Buffer.concat([Buffer.from(spki, 'hex'), state.ephPub]), format: 'der', type: 'spki' });
      ss = nodeCrypto.diffieHellman({ privateKey: kp.privateKey, publicKey: eph });
    } else {
      const ecdh = nodeCrypto.createECDH({ SECP256R1: 'prime256v1', SECP384R1: 'secp384r1', SECP521R1: 'secp521r1', SECP256K1: 'secp256k1' }[type]);
      ecdh.generateKeys();
      devPub = ecdh.getPublicKey(null, 'compressed');
      assert.equal(state.ephPub.length, devPub.length, 'our key comes compressed, as the API wants it');
      ss = ecdh.computeSecret(Buffer.from(state.ephPub));
    }
    const info = Buffer.concat([u16(Buffer.from('encedo-attest-pop:v1:ecdh')), u16(Buffer.from('vpn')), u16(devPub)]);
    const macKey = Buffer.from(nodeCrypto.hkdfSync('sha256', ss, state.nonce, info, 32));
    const mac = nodeCrypto.createHmac('sha256', macKey).update(Buffer.concat([info, u16(state.nonce), u16(state.ephPub)])).digest();
    const key = { kid: state.kid, type, modes: ['ECDH'], pubkey: { primary: b64(devPub) } };
    const r = await Attest.verify((await deviceToken({ state, key, pop: { mac: b64(mac) } })).jwt, state);
    assert.deepEqual(r.pop, { method: 'mac', result: 'ok' }, type);
    assert.equal(r.ok, true);
    mac[0] ^= 1;
    assert.deepEqual((await Attest.verify((await deviceToken({ state, key, pop: { mac: b64(mac) } })).jwt, state)).pop, { method: 'mac', result: 'fail' });
  }
  const old = await Attest.prepare({ aud: 'a', kid: '00112233445566778899aabbccddeeff', pop: 'ecdh', curve: 'CURVE25519' });
  assert.equal(old.state.type, 'CURVE25519', 'curve: the older name of type, still taken');
  await assert.rejects(Attest.prepare({ aud: 'a', kid: '00112233445566778899aabbccddeeff', pop: 'ecdh', type: 'ED25519' }), (e) => e.code === 'invalid_arg', 'ED25519 proves by signature');
  await assert.rejects(Attest.prepare({ aud: 'a', kid: '00112233445566778899aabbccddeeff', pop: 'ecdh', type: 'CURVE25519', curve: 'CURVE448' }), (e) => e.code === 'invalid_arg');
  await assert.rejects(Attest.prepare({ aud: 'a', pop: 'sig' }), (e) => e.code === 'invalid_arg', 'a PoP needs a key');
  await assert.rejects(withoutAlgs(['X448'], () => Attest.prepare({ aud: 'a', kid: '00112233445566778899aabbccddeeff', pop: 'ecdh', type: 'CURVE448' })),
    (e) => e.code === 'unsupported' && /challenge/.test(e.message), 'no X448 (a browser): unsupported, with the way out');
});

test('Attest.prepare / verify: KEM-MAC PoP of ML-KEM-512/768/1024', async () => {
  for (const [type, name, ctLen] of [['MLKEM512', 'ML-KEM-512', 768], ['MLKEM768', 'ML-KEM-768', 1088], ['MLKEM1024', 'ML-KEM-1024', 1568]]) {
    const kp = await crypto.subtle.generateKey({ name }, true, ['encapsulateBits', 'decapsulateBits']);
    const pubkey = new Uint8Array(await crypto.subtle.exportKey('raw-public', kp.publicKey));
    const kid = '00112233445566778899aabbccddeeff';
    const { request, state } = await Attest.prepare({ aud: 'pq', kid, pop: 'kem', type, pubkey });
    assert.equal(request.popArgs.ciphertext.length, ctLen);
    assert.equal(state.macKey.extractable, false, 'only a non-extractable MAC key is kept');
    const hem = mk();
    await hem.attest(await hem.authorizePassword('correct horse', `keymgmt:use:${kid}`), request);
    assert.deepEqual(mockLog().at(-1).body.pop_args, { ciphertext: b64(request.popArgs.ciphertext) });

    // The device: decapsulate, MAC over prefix | aud | pubkey (= info) || nonce | SHA-256(ciphertext).
    const ss = Buffer.from(await crypto.subtle.decapsulateBits({ name }, kp.privateKey, request.popArgs.ciphertext));
    const info = Buffer.concat([u16(Buffer.from('encedo-attest-pop:v1:kem')), u16(Buffer.from('pq')), u16(pubkey)]);
    const macKey = nodeCrypto.createHmac('sha256', nodeCrypto.createHmac('sha256', state.nonce).update(ss).digest()).update(Buffer.concat([info, Buffer.from([1])])).digest();   // HKDF by hand: node's caps info at 1024 B
    const ctHash = nodeCrypto.createHash('sha256').update(request.popArgs.ciphertext).digest();
    const mac = nodeCrypto.createHmac('sha256', macKey).update(Buffer.concat([info, u16(state.nonce), u16(ctHash)])).digest();
    const key = { kid, type, modes: ['MLKEM'], pubkey: { primary: b64(pubkey) } };
    const r = await Attest.verify((await deviceToken({ state, key, pop: { mac: b64(mac) } })).jwt, state);
    assert.deepEqual(r.failed, [], type);
    assert.deepEqual(r.pop, { method: 'mac', result: 'ok' });

    const other = new Uint8Array(pubkey); other[7] ^= 1;
    assert.deepEqual((await Attest.verify((await deviceToken({ state, key: { ...key, pubkey: { primary: b64(other) } }, pop: { mac: b64(mac) } })).jwt, state)).failed,
      ['key'], 'the token names another public key than the one we encapsulated to');
    mac[31] ^= 1;
    assert.deepEqual((await Attest.verify((await deviceToken({ state, key, pop: { mac: b64(mac) } })).jwt, state)).failed, ['pop']);
  }
  const kid = '00112233445566778899aabbccddeeff';
  await assert.rejects(Attest.prepare({ aud: 'a', kid, pop: 'kem', type: 'MLKEM768' }), (e) => e.code === 'invalid_arg', 'kem needs the pubkey');
  await assert.rejects(Attest.prepare({ aud: 'a', kid, pop: 'kem', type: 'MLKEM768', pubkey: new Uint8Array(800) }), (e) => e.code === 'invalid_arg', 'a 512 key as 768');
  await assert.rejects(Attest.prepare({ aud: 'a', kid, pop: 'kem', type: 'X25519', pubkey: new Uint8Array(32) }), (e) => e.code === 'invalid_arg');
  await assert.rejects(withoutAlgs(['ML-KEM-768'], () => Attest.prepare({ aud: 'a', kid, pop: 'kem', type: 'MLKEM768', pubkey: new Uint8Array(1184) })),
    (e) => e.code === 'unsupported', 'no ML-KEM (a browser, Node < 24.7): unsupported');
});

// ---- HPKE: the recipient side, written here on node:crypto, independent of the SDK -------------
const HPKE_T = {
  0x10: { hash: 'sha256', ns: 32, crv: 'P-256', n: 32 }, 0x11: { hash: 'sha384', ns: 48, crv: 'P-384', n: 48 }, 0x12: { hash: 'sha512', ns: 64, crv: 'P-521', n: 66 },
  0x20: { hash: 'sha256', ns: 32, okp: 'X25519' }, 0x21: { hash: 'sha512', ns: 64, okp: 'X448' },
  0x40: { mlkem: 'ML-KEM-512' }, 0x41: { mlkem: 'ML-KEM-768' }, 0x42: { mlkem: 'ML-KEM-1024' },
};
const KDF_T = { 1: 'sha256', 2: 'sha384', 3: 'sha512' };
const be16 = (n) => Buffer.from([n >> 8, n & 0xff]);
const hmacT = (h, key, data) => nodeCrypto.createHmac(h, key).update(data).digest();
const lxT = (h, suite, salt, label, ikm) => hmacT(h, salt, Buffer.concat([Buffer.from('HPKE-v1'), suite, Buffer.from(label), ikm]));
function leT(h, suite, prk, label, info, L) {
  const full = Buffer.concat([be16(L), Buffer.from('HPKE-v1'), suite, Buffer.from(label), info]);
  let t = Buffer.alloc(0), out = Buffer.alloc(0);
  for (let i = 1; out.length < L; i++) { t = hmacT(h, prk, Buffer.concat([t, full, Buffer.from([i])])); out = Buffer.concat([out, t]); }
  return out.subarray(0, L);
}
/** A recipient key: { pk (HPKE serialized), decap(enc) -> shared secret }; from the raw sk (and pk) of a vector or new. */
async function hpkeRecipient(kemId, skRaw = null, pkRaw = null) {
  const k = HPKE_T[kemId];
  if (k.mlkem) {
    let priv, pk;
    if (skRaw) { priv = await crypto.subtle.importKey('raw-seed', skRaw, { name: k.mlkem }, false, ['decapsulateBits']); pk = pkRaw; } else {
      const kp = await crypto.subtle.generateKey({ name: k.mlkem }, true, ['encapsulateBits', 'decapsulateBits']);
      priv = kp.privateKey; pk = Buffer.from(await crypto.subtle.exportKey('raw-public', kp.publicKey));
    }
    return { pk, decap: async (enc) => Buffer.from(await crypto.subtle.decapsulateBits({ name: k.mlkem }, priv, enc)) };
  }
  let privateKey;
  if (skRaw) {
    const jwk = k.okp ? { kty: 'OKP', crv: k.okp, d: b64url(skRaw), x: b64url(pkRaw) }
      : { kty: 'EC', crv: k.crv, d: b64url(skRaw), x: b64url(pkRaw.subarray(1, 1 + k.n)), y: b64url(pkRaw.subarray(1 + k.n)) };
    privateKey = nodeCrypto.createPrivateKey({ key: jwk, format: 'jwk' });
  } else {
    privateKey = k.okp ? nodeCrypto.generateKeyPairSync(k.okp.toLowerCase()).privateKey : nodeCrypto.generateKeyPairSync('ec', { namedCurve: k.crv }).privateKey;
  }
  const jwk = privateKey.export({ format: 'jwk' });
  const pk = k.okp ? Buffer.from(jwk.x, 'base64url') : Buffer.concat([Buffer.from([4]), Buffer.from(jwk.x, 'base64url'), Buffer.from(jwk.y, 'base64url')]);
  const pubOf = (raw) => nodeCrypto.createPublicKey({ format: 'jwk', key: k.okp ? { kty: 'OKP', crv: k.okp, x: b64url(raw) }
    : { kty: 'EC', crv: k.crv, x: b64url(raw.subarray(1, 1 + k.n)), y: b64url(raw.subarray(1 + k.n)) } });
  return {
    pk, privateKey,
    decap: async (enc) => {
      const dh = nodeCrypto.diffieHellman({ privateKey, publicKey: pubOf(Buffer.from(enc)) });
      const suite = Buffer.concat([Buffer.from('KEM'), be16(kemId)]);
      return leT(k.hash, suite, lxT(k.hash, suite, Buffer.alloc(0), 'eae_prk', dh), 'shared_secret', Buffer.concat([enc, pk]), k.ns);
    },
  };
}
/** SetupBaseR + Export, from the KEM shared secret. */
function hpkeExportT(kemId, kdfId, aeadId, ss, info, exporterContext, L) {
  const h = KDF_T[kdfId];
  const suite = Buffer.concat([Buffer.from('HPKE'), be16(kemId), be16(kdfId), be16(aeadId)]);
  const ksc = Buffer.concat([Buffer.from([0]), lxT(h, suite, Buffer.alloc(0), 'psk_id_hash', Buffer.alloc(0)), lxT(h, suite, Buffer.alloc(0), 'info_hash', info)]);
  const secret = lxT(h, suite, ss, 'secret', Buffer.alloc(0));
  const exp = leT(h, suite, secret, 'exp', ksc, { sha256: 32, sha384: 48, sha512: 64 }[h]);
  return { exp, value: leT(h, suite, exp, 'sec', exporterContext, L) };
}
const HPKE_VEC = JSON.parse(readFileSync(new URL('./hpke-vectors.json', import.meta.url), 'utf8'));
const KEM_NAME = { 0x10: 'DHKEM-P256', 0x11: 'DHKEM-P384', 0x12: 'DHKEM-P521', 0x20: 'DHKEM-X25519', 0x21: 'DHKEM-X448', 0x40: 'MLKEM512', 0x41: 'MLKEM768', 0x42: 'MLKEM1024' };
const KDF_NAME = { 1: 'HKDF-SHA256', 2: 'HKDF-SHA384', 3: 'HKDF-SHA512' };
const AEAD_NAME = { 1: 'AES128-GCM', 2: 'AES256-GCM', 3: 'CHACHA20-POLY1305', 0xffff: 'EXPORT_ONLY' };

/** Run fn with the sender's randomness fixed: the ephemeral DH key pair, or the ML-KEM encapsulation. */
async function withFixedEphemeral({ ephPair = null, encap = null }, fn) {
  const s = crypto.subtle;
  if (ephPair) s.generateKey = async () => ephPair;
  if (encap) s.encapsulateBits = async () => encap;
  try { return await fn(); } finally { delete s.generateKey; delete s.encapsulateBits; }
}

test('hpkeSendExport matches the RFC 9180 test vectors (DHKEM P-256 / P-521 / X25519 / X448, every KDF and AEAD id)', async () => {
  let n = 0;
  for (const v of HPKE_VEC.rfc9180) {
    const k = HPKE_T[v.kem_id];
    const skE = bytes(v.skEm), pkE = bytes(v.enc);
    const alg = k.okp ? { name: k.okp } : { name: 'ECDH', namedCurve: k.crv };
    const jwk = k.okp ? { kty: 'OKP', crv: k.okp, d: b64url(skE), x: b64url(pkE) }
      : { kty: 'EC', crv: k.crv, d: b64url(skE), x: b64url(pkE.subarray(1, 1 + k.n)), y: b64url(pkE.subarray(1 + k.n)) };
    const ephPair = { privateKey: await crypto.subtle.importKey('jwk', jwk, alg, false, ['deriveBits']),
      publicKey: await crypto.subtle.importKey('jwk', { ...jwk, d: undefined }, alg, true, []) };
    for (const x of v.exports) {
      const out = await withFixedEphemeral({ ephPair }, () => hpkeSendExport({ pubkey: bytes(v.pkRm), kem: KEM_NAME[v.kem_id] }, bytes(v.info),
        bytes(x.exporter_context), x.L, { kdf: KDF_NAME[v.kdf_id], aead: AEAD_NAME[v.aead_id] }));
      const what = `kem ${v.kem_id} kdf ${v.kdf_id} aead ${v.aead_id} ctx ${x.exporter_context}`;
      assert.equal(hex(out.enc), v.enc, what);
      assert.equal(hex(out.secret), x.exported_value, what);
      n++;
    }
    // and the recipient written here agrees with the vector (it checks the SDK in the PoP round trips below)
    const r = await hpkeRecipient(v.kem_id, bytes(v.skRm), bytes(v.pkRm));
    const ss = await r.decap(bytes(v.enc));
    assert.equal(hex(ss), v.shared_secret);
    assert.equal(hex(hpkeExportT(v.kem_id, v.kdf_id, v.aead_id, ss, bytes(v.info), Buffer.alloc(0), 1).exp), v.exporter_secret);
  }
  assert.equal(n, 96);
});

test('hpkeSendExport matches the draft-ietf-hpke-pq vectors (ML-KEM-512 / 768 / 1024)', async () => {
  for (const v of HPKE_VEC.hpke_pq) {
    const r = await hpkeRecipient(v.kem_id, bytes(v.skRm), bytes(v.pkRm));
    assert.equal(hex(await r.decap(bytes(v.enc))), v.shared_secret, `decap ${v.kem_id}`);
    if (v.kem_only) continue;    // DHKEM(P-384) with SHAKE256: the recipient's KEM part only (P-384 is covered by the round trip)
    for (const x of v.exports) {
      const encap = { sharedKey: bytes(v.shared_secret).buffer, ciphertext: bytes(v.enc).buffer };
      const out = await withFixedEphemeral({ encap }, () => hpkeSendExport({ pubkey: bytes(v.pkRm), kem: KEM_NAME[v.kem_id] }, bytes(v.info),
        bytes(x.exporter_context), x.L, { kdf: KDF_NAME[v.kdf_id], aead: AEAD_NAME[v.aead_id] }));
      assert.equal(hex(out.enc), v.enc);
      assert.equal(hex(out.secret), x.exported_value, `kem ${v.kem_id} ctx ${x.exporter_context}`);
    }
  }
  await assert.rejects(hpkeSendExport({ pubkey: new Uint8Array(1216), kem: 'X-Wing' }, '', 'x', 32), (e) => e.code === 'invalid_arg');
  await assert.rejects(hpkeSendExport({ pubkey: new Uint8Array(32), kem: 'DHKEM-X25519' }, '', 'x', 0), (e) => e.code === 'invalid_arg');
  await assert.rejects(hpkeSendExport({ pubkey: new Uint8Array(32), kem: 'DHKEM-X25519' }, '', 'x', 32), (e) => e.code === 'invalid_arg', 'an all-zero DH');
  await assert.rejects(hpkeSendExport({ pubkey: new Uint8Array(32), kem: 'DHKEM-X25519' }, '', 'x', 32, { kdf: 'SHA1' }), (e) => e.code === 'invalid_arg');
});

test('Attest.prepare / verify: HPKE export PoP of every HPKE key type, the device side an independent recipient', async () => {
  const kid = '00112233445566778899aabbccddeeff';
  const hem = mk();
  for (const [type, kemId, kdfId] of [['SECP256R1', 0x10, 1], ['SECP384R1', 0x11, 2], ['SECP521R1', 0x12, 3], ['CURVE25519', 0x20, 1], ['CURVE448', 0x21, 3],
    ['MLKEM512', 0x40, 1], ['MLKEM768', 0x41, 1], ['MLKEM1024', 0x42, 3]]) {
    const dev = await hpkeRecipient(kemId);
    // key.pubkey.primary: NIST compressed (the HPKE pk is 04 || X || Y), the others as HPKE serializes them
    const primary = HPKE_T[kemId].crv ? Buffer.concat([Buffer.from([2 | (dev.pk[dev.pk.length - 1] & 1)]), dev.pk.subarray(1, 1 + HPKE_T[kemId].n)]) : dev.pk;
    const { request, state } = await Attest.prepare({ aud: 'hpke-rp', kid, pop: 'hpke', type, pubkey: new Uint8Array(primary) });
    await hem.attest(await hem.authorizePassword('correct horse', `keymgmt:use:${kid}`), request);
    assert.deepEqual(mockLog().at(-1).body.pop_args, { enc: b64(request.popArgs.enc) });

    // The device: SetupBaseR(enc, info) with info = prefix | aud | pk (HPKE form) | nonce, Export("pop", 32).
    const info = Buffer.concat([u16(Buffer.from('encedo-attest-pop:v1:hpke')), u16(Buffer.from('hpke-rp')), u16(dev.pk), u16(state.nonce)]);
    const exp = hpkeExportT(kemId, kdfId, 0xffff, await dev.decap(request.popArgs.enc), info, Buffer.from('pop'), 32).value;
    const key = { kid, type, modes: ['HPKE'], pubkey: { primary: b64(primary) } };
    const r = await Attest.verify((await deviceToken({ state, key, pop: { export: b64(exp) } })).jwt, state);
    assert.deepEqual(r.failed, [], type);
    assert.deepEqual(r.pop, { method: 'export', result: 'ok' });
    exp[0] ^= 1;
    assert.deepEqual((await Attest.verify((await deviceToken({ state, key, pop: { export: b64(exp) } })).jwt, state)).pop, { method: 'export', result: 'fail' }, type);
    assert.deepEqual((await Attest.verify((await deviceToken({ state, key, pop: { mac: b64(exp) } })).jwt, state)).failed, ['pop'], 'a mac where an export was asked for');
  }
  await assert.rejects(Attest.prepare({ aud: 'a', kid, pop: 'hpke', type: 'SECP256K1', pubkey: new Uint8Array(33) }), (e) => e.code === 'invalid_arg', 'secp256k1 is no HPKE key');
  await assert.rejects(Attest.prepare({ aud: 'a', kid, pop: 'hpke', type: 'SECP256R1', pubkey: new Uint8Array(33) }), (e) => e.code === 'invalid_arg', 'not a point');
  await assert.rejects(withoutAlgs(['X448'], () => Attest.prepare({ aud: 'a', kid, pop: 'hpke', type: 'CURVE448', pubkey: new Uint8Array(56).fill(9) })),
    (e) => e.code === 'unsupported');
  await assert.rejects(withoutAlgs(['ML-KEM-512'], () => Attest.prepare({ aud: 'a', kid, pop: 'hpke', type: 'MLKEM512', pubkey: new Uint8Array(800) })),
    (e) => e.code === 'unsupported');
});

const pemDer = (pem) => Buffer.from(pem.replace(/-----[^-]+-----|\s/g, ''), 'base64');
const sha256Hex = (der) => nodeCrypto.createHash('sha256').update(der).digest('hex');
const TEST_DEVICE_CA = [sha256Hex(pemDer(PKI.custody))];   // the test PKI's Custody CA stands for the real device CAs

test('Attest.verifyDevice: the certificate holds the token key, comes from a device CA and chains to the pinned root', async () => {
  const { state } = await Attest.prepare({ aud: 'x' });
  const { jwt, point } = await deviceToken({ state });
  const r = await Attest.verify(jwt, state);
  const attest = new Attest(`${base}/att`);
  const cas = [PKI.root, PKI.attestation, PKI.custody];
  const pin = { rootSha256: PKI.rootSha256, deviceCaSha256: TEST_DEVICE_CA };
  const ok = await attest.verifyDevice(r.point, PKI.device, { cas, ...pin });
  assert.deepEqual(ok, { ok: true, chain: ['#0123TESTDEVICE', 'Encedo TEST Custody CA', 'Encedo TEST Attestation CA', 'Encedo TEST Root CA'] });
  assert.equal((await attest.verifyDevice(point, Buffer.from(PKI.device, 'base64'), { cas, ...pin })).ok, true, 'DER bytes too');

  assert.equal((await attest.verifyDevice(r.point, PKI.device, { cas, deviceCaSha256: TEST_DEVICE_CA })).reason, 'root', 'the real Encedo root is pinned by default');
  assert.equal((await attest.verifyDevice(r.point, PKI.device, { cas, rootSha256: PKI.rootSha256 })).reason, 'not_device', 'the real device CAs are pinned by default');
  assert.equal((await attest.verifyDevice(r.point, PKI.device, { cas: [PKI.root, PKI.custody], ...pin })).reason, 'issuer');
  const wrongKey = new Uint8Array(point); wrongKey[5] ^= 1;
  assert.equal((await attest.verifyDevice(wrongKey, PKI.device, { cas, ...pin })).reason, 'key', 'a certificate for another key');
  const tampered = Buffer.from(PKI.device, 'base64'); tampered[tampered.length - 80] ^= 1;   // inside the signature
  assert.equal((await attest.verifyDevice(r.point, tampered, { cas, ...pin })).reason, 'signature');
  assert.equal((await attest.verifyDevice(r.point, 'not a certificate', { cas })).reason, 'certificate');

  // Without cas the CA certificates come from attest.encedo.com /v1/device/pki, once.
  const before = mockLog().length;
  assert.equal((await attest.verifyDevice(r.point, PKI.device, pin)).ok, true);
  await attest.verifyDevice(r.point, PKI.device, pin);
  assert.equal(mockLog().slice(before).filter((l) => l.path === '/att/v1/device/pki').length, 1);
});

// A minimal X.509 writer for the CAs this test makes while it runs (nothing kept): DER, ECDSA P-256.
function der(tag, ...parts) {
  const body = Buffer.concat(parts.map((p) => Buffer.from(p)));
  let len = [body.length];
  if (body.length > 127) { len = []; for (let n = body.length; n; n >>= 8) len.unshift(n & 0xff); len.unshift(0x80 | len.length); }
  return Buffer.concat([Buffer.from([tag, ...len]), body]);
}
const derSeq = (...p) => der(0x30, ...p);
function derOid(s) {
  const a = s.split('.').map(Number), out = [40 * a[0] + a[1]];
  for (const v of a.slice(2)) { const b = [v & 0x7f]; for (let n = v >> 7; n; n >>= 7) b.unshift((n & 0x7f) | 0x80); out.push(...b); }
  return der(0x06, Buffer.from(out));
}
const derName = (cn) => derSeq(der(0x31, derSeq(derOid('2.5.4.3'), der(0x0c, Buffer.from(cn)))));
const derTime = (ms) => der(0x17, Buffer.from(new Date(ms).toISOString().replace(/[-:T]/g, '').slice(2, 14) + 'Z'));
function makeCert({ serial, issuer, subject, publicKey, signWith, ca }) {
  const sigAlg = derSeq(derOid('1.2.840.10045.4.3.2'));                               // ecdsa-with-SHA256
  const ext = ca ? [der(0xa3, derSeq(derSeq(derOid('2.5.29.19'), der(0x01, [0xff]), der(0x04, derSeq(der(0x01, [0xff]))))))] : [];
  const tbs = derSeq(der(0xa0, der(0x02, [2])), der(0x02, [serial]), sigAlg, derName(issuer),
    derSeq(derTime(Date.now() - 86400e3), derTime(Date.now() + 86400e3)), derName(subject),
    publicKey.export({ type: 'spki', format: 'der' }), ...ext);
  return derSeq(tbs, sigAlg, der(0x03, Buffer.concat([Buffer.from([0]), nodeCrypto.sign('sha256', tbs, signWith)])));
}

test('Attest.verifyDevice: a certificate for the device key from another branch of the root is not a device', async () => {
  // Made now, for this test only: a root, a CA that is not a device CA (like the Encedo Signer CA,
  // which certifies the firmware release keys) and a certificate it issues for the device's own key.
  const { state } = await Attest.prepare({ aud: 'x' });
  const { jwt } = await deviceToken({ state });
  const r = await Attest.verify(jwt, state);
  const ec = () => nodeCrypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const root = ec(), signer = ec();
  const devicePub = nodeCrypto.createPublicKey(nodeCrypto.createPrivateKey({ key: Buffer.from(PKI.devicePkcs8, 'base64'), format: 'der', type: 'pkcs8' }));
  const rootDer = makeCert({ serial: 1, issuer: 'TEST Root', subject: 'TEST Root', publicKey: root.publicKey, signWith: root.privateKey, ca: true });
  const signerDer = makeCert({ serial: 3, issuer: 'TEST Root', subject: 'TEST Signer CA', publicKey: signer.publicKey, signWith: root.privateKey, ca: true });
  const leafDer = makeCert({ serial: 1, issuer: 'TEST Signer CA', subject: 'User1', publicKey: devicePub, signWith: signer.privateKey });

  const attest = new Attest(`${base}/att`);
  const opts = { cas: [rootDer, signerDer], rootSha256: sha256Hex(rootDer) };
  assert.deepEqual(await attest.verifyDevice(r.point, leafDer, { ...opts, deviceCaSha256: TEST_DEVICE_CA }),
    { ok: false, chain: ['User1'], reason: 'not_device' }, 'right key, valid chain to the pinned root, but not a device CA');
  assert.equal((await attest.verifyDevice(r.point, leafDer, opts)).reason, 'not_device', 'nor with the default device CAs');
  // the same chain passes only when that CA is named a device CA - so the chain itself is valid
  assert.deepEqual(await attest.verifyDevice(r.point, leafDer, { ...opts, deviceCaSha256: [sha256Hex(signerDer)] }),
    { ok: true, chain: ['User1', 'TEST Signer CA', 'TEST Root'] });
});

test('Attest level 2: validate and skidKnown at attest.encedo.com', async () => {
  const attest = new Attest(`${base}/att`);
  assert.deepEqual(await attest.validate({ attestation: 'J.W.T' }, { crt: new Uint8Array([1, 2]) }), { status: 'valid', expired: false });
  assert.deepEqual(mockLog().at(-1).body, { jwt: 'J.W.T', crt: b64([1, 2]) });
  assert.equal(await attest.skidKnown('ABCDEF0123456789abcdef0123456789abcdef01'), true);
  assert.equal(mockLog().at(-1).path, '/att/v1/device/skid/abcdef0123456789abcdef0123456789abcdef01');
  await assert.rejects(attest.skidKnown('xyz'), (e) => e.code === 'invalid_arg');
});

test('Attest challenge mode: attest.encedo.com makes the request, the HEM answers it, validate checks it (stubbed service)', async () => {
  const attest = new Attest(`${base}/att`);
  const kid = '00112233445566778899AABBCCDDEEFF';
  const pubkey = new Uint8Array(32).fill(9);
  const c = await attest.challenge({ aud: 'wg-hub', kid, pop: 'hpke', type: 'CURVE25519', pubkey, bind: strBytes('wg-pub'), includeMetadata: true });
  assert.deepEqual(mockLog().at(-1).body, { aud: 'wg-hub', kid, pop: 'hpke', type: 'CURVE25519', pubkey: b64(pubkey), bind: b64(strBytes('wg-pub')) });
  assert.equal(c.challenge, '0123456789abcdef0123456789abcdef');
  assert.equal(c.expires, 1797784000);
  assert.deepEqual(c.request, { nonce: new Uint8Array(32).fill(1), aud: 'wg-hub', kid, includeMetadata: true, popArgs: { enc: new Uint8Array(32).fill(4) } });

  // the request goes to the HEM as it is: the wire form is attest's own
  const hem = mk();
  await hem.attest(await hem.authorizePassword('correct horse', `keymgmt:use:${kid}`), c.request);
  assert.deepEqual(mockLog().at(-1).body, { nonce: b64(new Uint8Array(32).fill(1)), aud: 'wg-hub', kid, include_metadata: true, pop_args: { enc: b64(new Uint8Array(32).fill(4)) } });

  const v = await attest.validate({ attestation: 'J.W.T' }, { challenge: c.challenge });
  assert.deepEqual(mockLog().at(-1).body, { jwt: 'J.W.T', challenge: c.challenge });
  assert.equal(v.status, 'valid');
  assert.equal(v.pop, 'export');
  assert.deepEqual(v.key, { kid: '00112233445566778899aabbccddeeff', type: 'CURVE25519', pubkey: b64(pubkey) });
  assert.equal(v.bind, b64(strBytes('wg-pub')));
  assert.deepEqual(await attest.validate('J.W.T', { challenge: 'ffffffffffffffffffffffffffffffff' }), { status: 'invalid', challenge: 'unknown' });

  // every PoP method: pop_args come back as bytes under the names hem.attest() takes
  assert.deepEqual((await attest.challenge({ aud: 'a', kid, pop: 'sig' })).request.popArgs, {});
  assert.deepEqual(mockLog().at(-1).body, { aud: 'a', kid, pop: 'sig' }, 'sig: no type, no pubkey');
  assert.deepEqual((await attest.challenge({ aud: 'a', kid, pop: 'ecdh', type: 'SECP256K1' })).request.popArgs, { verifierEphPub: new Uint8Array(33).fill(2) });
  assert.deepEqual(mockLog().at(-1).body, { aud: 'a', kid, pop: 'ecdh', type: 'SECP256K1' }, 'ecdh: no pubkey');
  assert.deepEqual((await attest.challenge({ aud: 'a', kid, pop: 'kem', type: 'MLKEM768', pubkey: new Uint8Array(1184) })).request.popArgs, { ciphertext: new Uint8Array(1088).fill(3) });
  const plain = await attest.challenge({ aud: 'a' });
  assert.deepEqual(plain.request, { nonce: new Uint8Array(32).fill(1), aud: 'a' }, 'the device alone');

  // checked before anything is sent
  const bad = (args, why) => assert.rejects(attest.challenge(args), (e) => e.code === 'invalid_arg', why);
  await bad({ aud: '' }, 'aud');
  await bad({ aud: 'x'.repeat(65) }, 'aud too long');
  await bad({ aud: 'ż' }, 'aud not ASCII');
  await bad({ aud: 'a', pop: 'sig' }, 'pop without kid');
  await bad({ aud: 'a', kid: 'K1', pop: 'sig' }, 'kid not hex');
  await bad({ aud: 'a', kid, pop: 'ecdh' }, 'ecdh without type');
  await bad({ aud: 'a', kid, pop: 'kem', type: 'MLKEM768' }, 'kem without pubkey');
  await bad({ aud: 'a', kid, pop: 'hpke', type: 'SECP256K1', pubkey }, 'secp256k1 is no HPKE key');
  await bad({ aud: 'a', kid, pop: 'mac' }, 'no such method');
  await bad({ aud: 'a', bind: new Uint8Array(65) }, 'bind 1..64 B');
  await assert.rejects(attest.validate('J.W.T', { challenge: 'nope' }), (e) => e.code === 'invalid_arg');

  state.attestBusy = true;
  try {
    await assert.rejects(attest.challenge({ aud: 'a' }), (e) => e instanceof HemError && e.code === 'http_503' && e.data?.error === 'busy');
  } finally { state.attestBusy = false; }
});

const VECTORS = [
  ['00000000000000000000000000000000', 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about'],
  ['0000000000000000000000000000000000000000000000000000000000000000', ('abandon '.repeat(23) + 'art')],
  ['7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f', 'legal winner thank year wave sausage worth useful legal winner thank yellow'],
  ['80808080808080808080808080808080', 'letter advice cage absurd amount doctor acoustic avoid letter advice cage above'],
  ['ffffffffffffffffffffffffffffffff', ('zoo '.repeat(11) + 'wrong')],
  ['ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff', ('zoo '.repeat(23) + 'vote')],
];
const bytes = (hex) => new Uint8Array(Buffer.from(hex, 'hex'));
const hex = (b) => Buffer.from(b).toString('hex');

test('BIP39 encoding matches the official vectors, both ways', async () => {
  for (const [entropy, mnemonic] of VECTORS) {
    assert.equal(await entropyToMnemonic(bytes(entropy)), mnemonic, entropy);
    assert.equal(hex(await mnemonicToEntropy(mnemonic)), entropy, mnemonic);
  }
});

test('generateMnemonic makes 24 distinct words that round-trip', async () => {
  const seen = new Set();
  for (let i = 0; i < 20; i++) {
    const m = await generateMnemonic();
    assert.equal(m.split(' ').length, 24);
    const e = await mnemonicToEntropy(m);
    assert.equal(e.length, 32);
    assert.equal(await entropyToMnemonic(e), m);
    seen.add(m);
  }
  assert.equal(seen.size, 20, 'every generated secret is different');
  assert.equal((await generateMnemonic(128)).split(' ').length, 12);
  await assert.rejects(generateMnemonic(200), (e) => e.code === 'mnemonic_invalid');
});

test('BIP39_WORDS is the English list: 2048 words, frozen, four letters settle one', async () => {
  assert.equal(BIP39_WORDS.length, 2048);
  assert.ok(Object.isFrozen(BIP39_WORDS));
  assert.equal(BIP39_WORDS[0], 'abandon');
  assert.equal(BIP39_WORDS[2047], 'zoo');
  const sha = nodeCrypto.createHash('sha256').update(BIP39_WORDS.join('\n') + '\n').digest('hex');
  assert.equal(sha, '2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda');
  assert.equal(new Set(BIP39_WORDS.map((w) => w.slice(0, 4))).size, 2048);
});

test('a mistyped word is caught and named, and the checksum is enforced', async () => {
  const good = VECTORS[1][1];
  assert.equal(await validateMnemonic(good), true);

  // a word that is not in the list: the error says which one
  const typo = good.split(' '); typo[6] = 'abandonn';
  const e1 = await mnemonicToEntropy(typo.join(' ')).catch((e) => e);
  assert.equal(e1.code, 'mnemonic_invalid');
  assert.deepEqual(e1.data, { word: 7, value: 'abandonn' });

  // a real word in the wrong place: the checksum catches it
  const swapped = good.split(' '); swapped[3] = 'ability';
  await assert.rejects(mnemonicToEntropy(swapped.join(' ')), (e) => e.code === 'mnemonic_checksum');
  assert.equal(await validateMnemonic(swapped.join(' ')), false);

  // wrong length
  await assert.rejects(mnemonicToEntropy('abandon abandon abandon'), (e) => e.code === 'mnemonic_invalid');

  // case and spacing do not matter
  assert.equal(hex(await mnemonicToEntropy('  ABANDON   ' + 'abandon '.repeat(22) + 'ART ')), VECTORS[1][0]);
});

test('initialize with a mnemonic writes that key as masterkey', async () => {
  const hem = mk();
  const mnemonic = await generateMnemonic();
  const entropy = await mnemonicToEntropy(mnemonic);

  const r = await hem.initialize({ mnemonic }, 'user-password', { user: 'Ann', hostname: 'my.ence.do' });
  assert.equal(r.instanceid, 'INST-1');
  assert.equal(await hem.authorizePassword(null, 'system:config'), r.token, 'the init token is cached: no second sign-in');

  // The master public key on the device is X25519(entropy) — the words are the key.
  const priv = await crypto.subtle.importKey('pkcs8',
    Buffer.concat([Buffer.from('302e020100300506032b656e042204209'.slice(0, 32), 'hex'), Buffer.from(entropy)]),
    'X25519', false, ['deriveBits']).catch(() => null);
  assert.ok(state.initCfg.masterkey, 'masterkey written');
  assert.equal(state.initCfg.user, 'Ann');
  assert.equal(state.initIss, state.initCfg.masterkey, 'the eJWT is signed by the master key');
  assert.notEqual(state.initCfg.userkey, state.initCfg.masterkey);

  // The same words authorise afterwards, and produce the same public key.
  const token = await hem.authorizeMaster(mnemonic, 'system:config');
  assert.equal(jwtParse(token).scope, 'system:config');
  const authEjwt = state.log.filter((l) => l.path === '/dev/api/auth/token' && l.method === 'POST').pop();
  const iss = JSON.parse(Buffer.from(authEjwt.body.auth.split('.')[1], 'base64url').toString()).iss;
  assert.equal(iss, state.initCfg.masterkey, 'authorizeMaster signs with the master key');

  // A wrong word never reaches the network.
  const before = state.log.length;
  await assert.rejects(hem.authorizeMaster(mnemonic.replace(/^\S+/, 'zoo'), 'keymgmt:list'), (e) => e.code === 'mnemonic_checksum');
  assert.equal(state.log.length, before, 'no request for an invalid mnemonic');
});

test('the v1 derivation is available for an existing device and differs from the new one', async () => {
  const hem = mk();
  const mnemonic = VECTORS[1][1];   // 24 x abandon ... art
  await hem.authorizeMaster(mnemonic, 'legacy-scope', { legacy: true });
  const ejwt = state.log.filter((l) => l.path === '/dev/api/auth/token' && l.method === 'POST').pop();
  const legacyIss = JSON.parse(Buffer.from(ejwt.body.auth.split('.')[1], 'base64url').toString()).iss;

  const hem2 = mk();
  await hem2.authorizeMaster(mnemonic, 'new-scope');
  const ejwt2 = state.log.filter((l) => l.path === '/dev/api/auth/token' && l.method === 'POST').pop();
  const newIss = JSON.parse(Buffer.from(ejwt2.body.auth.split('.')[1], 'base64url').toString()).iss;

  assert.notEqual(legacyIss, newIss, 'the two derivations give different master keys');
  // Regression vector for the all-zero 24-word mnemonic, taken from the v1
  // libraries themselves (jsbip39 + sjcl + tweetnacl, run against this value).
  assert.equal(legacyIss, 'npHoBqiizdNniy/kAK2QJnlTAdGVxgA7dza2FKIaqhY=');
});

test('the UI check: 201 / 200 with no body is a pass, 406 a failure', async () => {
  const hem = mk();
  const token = await hem.authorizePassword('correct horse', 'system:upgrade');
  state.uiChecks = 0; state.uiFails = false;
  assert.equal(await hem.waitUiCheck(token, { pollInterval: 5 }), true);
  state.uiChecks = 0; state.uiFails = true;
  await assert.rejects(hem.waitUiCheck(token, { pollInterval: 5 }), (e) => e.code === 'http_406');
  state.uiFails = false;
});

test('device limits are checked before a request goes out', async () => {
  const hem = mk();
  const token = await hem.authorizePassword('correct horse', 'keymgmt:list');
  const kid = '00112233445566778899aabbccddeeff';
  const before = state.log.length;
  const bad = (e) => e instanceof HemError && e.code === 'invalid_arg';
  const old = (e) => e instanceof HemError && e.code === 'fw_unsupported';
  await assert.rejects(hem.authorizePassword('correct horse', 'keymgmt:get', { ctx: 'x'.repeat(65) }), old, 'token ctx 1..64 on firmware 1.3');
  await assert.rejects(hem.authorizePassword('correct horse', 'keymgmt:get', { ctx: 'x'.repeat(256) }), bad, 'and never over 255');
  await assert.rejects(hem.authorizePassword('correct horse', 'keymgmt:get', { ctx: '' }), bad, 'an empty ctx too');
  await assert.rejects(hem.authorizeRemote('keymgmt:get', { note: 'n'.repeat(129) }), bad, 'note 1..128');
  // The firmware counts bytes of UTF-8 (strlen), so 33 x 'ż' (66 B) is over 64 although it is 33 characters.
  await assert.rejects(hem.authorizePassword('correct horse', 'keymgmt:get', { ctx: 'ż'.repeat(33) }), old, 'token ctx counted in UTF-8 bytes');
  await assert.rejects(hem.authorizeRemote('keymgmt:get', { note: 'ż'.repeat(65) }), bad, 'note counted in UTF-8 bytes');
  await assert.rejects(hem.authorizeRemote('keymgmt:get', { ctx: 'ż'.repeat(30), require: { uv: 'pin' } }), old, 'remote ctx with require counted in UTF-8 bytes');
  await assert.rejects(hem.exdsaSign(token, kid, new Uint8Array(2049)), bad, 'msg 1..2048');
  await assert.rejects(hem.exdsaSign(token, kid, 'm', { alg: 'Ed25519ctx', ctx: new Uint8Array(256) }), bad, 'ctx 1..255');
  await assert.rejects(hem.mldsaVerify(token, kid, new Uint8Array(2049), new Uint8Array(1)), bad);
  await assert.rejects(hem.cipherEncrypt(token, kid, 'm', 'AES256-GCM', { aad: new Uint8Array(257) }), bad, 'aad 1..256');
  await assert.rejects(hem.cipherDecrypt(token, kid, new Uint8Array(2065), 'AES256-GCM', { iv: new Uint8Array(12) }), bad, 'ct up to 2064');
  await assert.rejects(hem.hpkeOpen(token, kid, new Uint8Array(32), new Uint8Array(16)), bad, 'ct 17..2064');
  await assert.rejects(hem.hpkeSeal(token, { kid }, new Uint8Array(2049)), bad);
  await assert.rejects(hem.getKeyPublicInfo(token, '../system/reboot'), bad, 'a KID in the path is 32 hex');
  await assert.rejects(hem.deleteKey(token, 'zz'), bad);
  const reached = state.log.slice(before).filter((e) => e.path !== '/dev/api/system/version');
  assert.deepEqual(reached, [], 'none of them reached the device (the firmware version is read once, for the ctx over 64 bytes)');
  assert.equal(state.log.slice(before).length - reached.length, 1, 'and only once, also when it holds no number');
});

test('authorizeRemote: a narrower token is returned and cached on what it holds; a wider one is refused (scope_widened)', async () => {
  state.eventPolls = 0; state.eventReadyAfter = 1; state.eventAnswer = { authreply: 'reply-from-phone' };
  const hem = mk();
  state.extGranted = ['keymgmt:list'];                          // the phone approved one of the two
  const t = await hem.authorizeRemote(['keymgmt:list', 'logger:get'], { pollInterval: 5 });
  assert.deepEqual(jwtParse(t).scope, ['keymgmt:list']);
  assert.ok(hem.tokens.some((e) => JSON.stringify(e.scope) === JSON.stringify(['keymgmt:list'])), 'cached on the scope it holds');
  hem.clearKeys();
  state.extGranted = 'system:config';                           // more than was asked
  await assert.rejects(hem.authorizeRemote('keymgmt:list', { pollInterval: 5 }), (e) => e instanceof HemError && e.code === 'scope_widened');
  assert.equal(hem.tokens.length, 0, 'not cached');
  state.extGranted = undefined;
});

test('authorizeRemote onNarrowed / requireAll: less than asked is reported; a drive read-only is narrower, not wider', async () => {
  state.eventPolls = 0; state.eventReadyAfter = 1; state.eventAnswer = { authreply: 'reply-from-phone' };
  const hem = mk();
  let seen = null;
  state.extGranted = ['storage:disk0', 'system:config'];        // writing off, logger:get left out
  const t = await hem.authorizeRemote(['logger:get', 'storage:disk0:rw', 'system:config'], { pollInterval: 5, onNarrowed: (n) => { seen = n; } });
  assert.deepEqual(jwtParse(t).scope, ['storage:disk0', 'system:config'], 'read-only is not scope_widened');
  assert.deepEqual(seen.missing, ['logger:get', 'storage:disk0:rw']);
  assert.deepEqual(seen.granted, ['storage:disk0', 'system:config']);
  assert.equal(seen.token, t);
  hem.clearKeys();
  state.extGranted = 'keymgmt:list';
  await assert.rejects(hem.authorizeRemote(['keymgmt:list', 'keymgmt:get'], { pollInterval: 5, requireAll: true }),
    (e) => e.code === 'scope_narrowed' && e.data.missing.join() === 'keymgmt:get');
  assert.equal(hem.tokens.length, 0, 'requireAll caches nothing');
  hem.clearKeys();
  seen = null;
  state.extGranted = undefined; state.extAsked = undefined;
  await hem.authorizeRemote('remote', { pollInterval: 5, onNarrowed: (n) => { seen = n; } });
  assert.equal(seen, null, 'all of it: no call');
  state.extGranted = 'storage:disk1:rw';
  await assert.rejects(hem.authorizeRemote('storage:disk1', { pollInterval: 5 }), (e) => e.code === 'scope_widened', 'read-only asked, rw granted');
  state.extGranted = undefined;
});

test('updateKey sends only what changes: label, description, both; null / "" removes the description (firmware with DEV-519)', async () => {
  const hem = mk();
  const sent = () => state.log.filter((e) => e.path === '/dev/api/keymgmt/update').at(-1).body;
  const kid = '00112233445566778899aabbccddeeff';
  await hem.updateKey('t', kid, 'new label');
  assert.deepEqual(sent(), { kid, label: 'new label' }, 'descr not given: kept on the device');
  await hem.updateKey('t', kid, null, 'note');
  assert.deepEqual(sent(), { kid, descr: b64(new TextEncoder().encode('note')) }, 'label null: kept');
  await hem.updateKey('t', kid, 'both', new Uint8Array([1, 2]));
  assert.deepEqual(sent(), { kid, label: 'both', descr: b64([1, 2]) });
  await hem.updateKey('t', kid, null, null);
  assert.deepEqual(sent(), { kid, descr: '' }, 'null removes the description');
  await hem.updateKey('t', kid, 'x', '');
  assert.deepEqual(sent(), { kid, label: 'x', descr: '' });
  await assert.rejects(hem.updateKey('t', kid, null), (e) => e.code === 'invalid_arg', 'nothing to change');
});

// -- DEV-535: the SDK picks the token -------------------------------------------------

const scopeOfPost = (entry) => JSON.parse(Buffer.from(entry.body.auth.split('.')[1], 'base64url').toString()).scope;

test('REQUIRED_SCOPES names only methods HEM has; each gives one or more scopes, a kid in its own', () => {
  for (const [name, entry] of Object.entries(REQUIRED_SCOPES)) {
    assert.equal(typeof HEM.prototype[name], 'function', name);
    const list = typeof entry === 'function' ? entry('K9', 'CT', { extKid: 'X9' }) : entry;
    assert.ok(Array.isArray(list) && list.length >= 1, name);
    for (const s of list.flat()) assert.match(s, /^(system|keymgmt|logger|auth):[a-z:0-9]+$/i, name);
  }
  assert.deepEqual(REQUIRED_SCOPES.exdsaSign('K9'), ['keymgmt:use:K9']);
  assert.deepEqual(REQUIRED_SCOPES.xwingDecaps('K9', 'CT', { extKid: 'X9' }), [['keymgmt:use:K9', 'keymgmt:use:X9']], 'one token holding both');
  assert.equal(REQUIRED_SCOPES.reboot[0], 'system:config');
});

test('a call without a token uses any cached token that satisfies it, and asks for nothing', async () => {
  const hem = mk();
  await hem.authorizePassword('correct horse', 'logger:get');
  const posts = authPosts().length;
  const config = await hem.getConfig();                 // accepts system:config, logger:get, auth:ext:pair
  assert.equal(config.eid, state.eid);
  assert.equal(authPosts().length, posts, 'the logger:get token served it');
  assert.ok(state.log.at(-1).auth.startsWith('Bearer '));
});

test('nothing cached: the first scope is obtained with the password remembered for this boot', async () => {
  const hem = mk();
  await hem.authorizePassword('correct horse', 'keymgmt:list');
  const posts = authPosts().length;
  await hem.reboot();                                   // system:config, system:upgrade or system:shutdown
  assert.equal(authPosts().length, posts + 1);
  assert.equal(scopeOfPost(authPosts().at(-1)), 'system:config', 'the first of the three');
});

test('nothing cached and nothing remembered: the authorize callback is asked, or auth_password_required', async () => {
  const asked = [];
  const hem = mk({ authorize: async (scope) => { asked.push(scope); return hem.authorizePassword('correct horse', scope, { remember: false }); } });
  const keys = await hem.listKeys();
  assert.ok(Array.isArray(keys.list));
  assert.deepEqual(asked, ['keymgmt:list']);
  await hem.listKeys();
  assert.deepEqual(asked, ['keymgmt:list'], 'cached the second time');
  await assert.rejects(mk().listKeys(), (e) => e.code === 'auth_password_required');
  assert.throws(() => mk({ authorize: 'no' }), (e) => e.code === 'invalid_arg');
});

test('a token passed is used as it is; null still means no token', async () => {
  const hem = mk();
  await hem.getConfig('explicit-token');
  assert.equal(state.log.at(-1).auth, 'Bearer explicit-token');
  await hem.selftest(null).catch(() => {});
  assert.equal(state.log.at(-1).auth, null);
});

test('after a reboot authorizePassword with the password typed gets a new token, not the cached one of the old boot (DEV-535)', async () => {
  const hem = mk();
  await hem.authorizePassword('correct horse', 'system:config');
  await hem.getStatus();
  assert.equal(hem.tokens.length, 1, 'a status changes nothing: the boot is told by the spk alone');
  await rebootMock();
  const posts = authPosts().length;
  const token = await hem.authorizePassword('correct horse', 'system:config');
  assert.equal(authPosts().length, posts + 1, 'a new token: a typed password looks only at tokens of the current spk (2026-11-25, Manager sign-in after a reboot)');
  await hem.getConfig(token);
});

test('a picked token refused with 401 (a reboot the SDK did not see) is renewed once and the call goes through', async () => {
  const asked = [];
  const hem = mk({ authorize: async (scope) => { asked.push(scope); return hem.authorizePassword('correct horse', scope); } });
  await hem.authorizePassword('correct horse', 'system:config');
  await hem.getStatus();                                // fresh: no status check before the next call
  await rebootMock();                                   // behind the SDK's back
  const config = await hem.getConfig();
  assert.equal(config.eid, state.eid);
  assert.deepEqual(asked, ['system:config'], 'the remembered password was of the old boot: the callback was asked');
});

test('a new spk drops the remembered password, not the tokens: a token leaves the cache at its exp or when refused (owner, 2026-12-25)', async () => {
  const hem = mk();
  await hem.authorizePassword('correct horse', 'system:config');
  await rebootMock();                                   // new spk (on FW 1.4 also the 12 h rotation)
  await assert.rejects(hem.authorizePassword(null, 'keymgmt:list'), (e) => e.code === 'auth_password_required', 'K_s was bound to the old spk');
  await hem.authorizePassword('correct horse', 'keymgmt:list');
  assert.deepEqual(hem.tokens.map((t) => t.scope).sort(), ['keymgmt:list', 'system:config'], 'the system:config token stays until it is refused');
});

test('a cached token the device refuses (401) leaves the cache alone; a picked one is replaced and the call goes through', async () => {
  const asked = [];
  const hem = mk({ authorize: async (scope) => { asked.push(scope); return hem.authorizePassword('correct horse', scope); } });
  await hem.authorizePassword('correct horse', 'system:config');
  await hem.authorizePassword('correct horse', 'keymgmt:list');
  await rebootMock();                                   // both tokens are dead now
  assert.equal((await hem.getConfig()).eid, state.eid);
  assert.deepEqual(asked, ['system:config'], 'the remembered password was of the old boot: asked again');
  assert.equal(hem.tokens.filter((t) => t.scope === 'system:config').length, 1, 'the refused token is gone, its replacement is there');
  assert.ok(hem.tokens.some((t) => t.scope === 'keymgmt:list'), 'the token nobody used yet is still cached');
});

test('a device that refuses a challenge with 403 (no clock after a boot) hands the token over to authorize, which can check in first (DEV-535)', async () => {
  const asked = [];
  const hem = mk({ authorize: async (scope) => { asked.push(scope); state.clockUnset = false; return hem.authorizePassword('correct horse', scope); } });
  await hem.authorizePassword('correct horse', 'keymgmt:list');   // a password remembered
  state.clockUnset = true;
  try {
    const keys = await hem.listKeys(undefined, { offset: 0 });       // cached: no challenge needed
    assert.ok(keys.list);
    await hem.getConfig();                                           // a new token: the challenge gets 403
    assert.deepEqual(asked, ['system:config'], 'the callback was asked (and set the clock, as a check-in does)');
  } finally {
    state.clockUnset = false;
  }
});

test('testExtAuth: eight digits to one phone through the broker, with the MAC; a phone FCM forgot is http_409', async () => {
  const hem = mk();
  const token = await hem.authorizePassword('correct horse', 'system:config');
  const r = await hem.testExtAuth(token, 'PID9');
  assert.match(r.code, /^[0-9]{8}$/);
  assert.equal(r.sent, true);
  const sent = state.log.filter((l) => l.path === '/brk/notify/subscribers/test').pop();
  assert.deepEqual({ pid: sent.body.pid, code: sent.body.code, epk: sent.body.epk }, { pid: 'PID9', code: r.code, epk: 'EPK-' + state.eid });
  assert.deepEqual(await hem.testExtAuth(token, 'PID9', '00001234'), { code: '00001234', sent: true });
  await assert.rejects(hem.testExtAuth(token, 'PID9', '1234'), (e) => e.code === 'bad_input');
  await assert.rejects(hem.testExtAuth(token, 'GONE'), (e) => e.code === 'http_409');
});

// ---- firmware 1.4 -----------------------------------------------------------------

const FW14 = 'Encedo nGINE FW v1.4.0';
async function onFw14(fn) {
  state.fwv = FW14;
  try { return await fn(); } finally { state.fwv = undefined; }
}

test('firmware(): read once from system/version and kept; getVersion() refreshes it', async () => {
  await onFw14(async () => {
    const hem = mk();
    const before = state.log.filter((e) => e.path === '/dev/api/system/version').length;
    assert.deepEqual(await hem.firmware(), { text: FW14, major: 1, minor: 4, patch: 0, development: false });
    await hem.firmware();
    assert.equal(state.log.filter((e) => e.path === '/dev/api/system/version').length, before + 1, 'asked once');
    state.fwv = 'v1.3.1-sim';
    assert.equal((await hem.getVersion()).fwv, 'v1.3.1-sim');
    assert.equal((await hem.firmware()).minor, 3, 'getVersion() refreshed it');
  });
  assert.equal(await mk().firmware(), null, 'no number in fwv: null');
});

test('an option of firmware 1.4 on 1.3 is refused before the request (fw_unsupported), never sent to be ignored', async () => {
  state.fwv = 'Encedo nGINE FW v1.3.0';
  try {
    const hem = mk();
    const old = (e) => e instanceof HemError && e.code === 'fw_unsupported' && e.data.needs === '1.4.0';
    const posts = authPosts().length;
    await assert.rejects(hem.authorizePassword('correct horse', 'keymgmt:list', { ctx: { l: 'x', u: 1 } }), old);
    await assert.rejects(hem.authorizePassword('correct horse', 'keymgmt:list', { usesForce: true }), old);
    await assert.rejects(hem.authorizeRemote('keymgmt:list', { ctx: { l: 'x' } }), old);
    assert.equal(authPosts().length, posts, 'no login was sent');
    await hem.authorizeRemote('keymgmt:list', { pollInterval: 5, require: { uv: 'bio' }, ttl: 600 });
    assert.equal(state.log.filter((e) => e.path === '/dev/api/auth/ext/request').at(-1).body.ctx, 'uv=bio;ttl=600', 'require / ttl on 1.3: the text, as before');
  } finally { state.fwv = undefined; }
});

test('ctx as an object (FW 1.4): checked whole, sent with its keys sorted; a token with u or h is never cached', async () => {
  await onFw14(async () => {
    const hem = mk();
    const h = await messageHash('invoice 7');
    assert.equal(h, nodeCrypto.createHash('sha256').update('invoice 7').digest('base64'));
    const posts = authPosts().length;
    const t1 = await hem.authorizePassword('correct horse', 'keymgmt:list', { ctx: { u: 1, l: 'invoice 7', h } });
    const sent = JSON.parse(Buffer.from(authPosts().at(-1).body.auth.split('.')[1], 'base64url').toString()).ctx;
    assert.deepEqual(Object.keys(sent), ['h', 'l', 'u'], 'keys sorted');
    assert.deepEqual(jwtParse(t1).ctx, { h, l: 'invoice 7', u: 1 });
    await hem.authorizePassword(null, 'keymgmt:list', { ctx: { l: 'invoice 7', u: 1, h } });
    assert.equal(authPosts().length, posts + 2, 'not cached: a second login');
    assert.equal(hem.tokens.length, 0);
    await hem.authorizePassword(null, 'keymgmt:list', { ctx: { l: 'batch' } });
    assert.ok(await hem.authorizePassword(null, 'keymgmt:list', { ctx: { l: 'batch' } }));
    assert.equal(authPosts().length, posts + 3, 'a label alone limits nothing: cached');
    await hem.authorizePassword(null, 'keymgmt:list', { ctx: 'y'.repeat(200) });   // 1..255 on 1.4

    const bad = (e) => e instanceof HemError && e.code === 'invalid_arg';
    for (const [ctx, why] of [
      [{}, 'empty'], [{ x: 1 }, 'unknown key'], [{ h: 'abc' }, 'h not 32 bytes'], [{ u: 0 }, 'u 1..65535'], [{ u: 65536 }, 'u'],
      [{ l: '' }, 'empty label'], [{ t: 600 }, 't is for the phone'], [{ uv: 'bio' }, 'uv is for the phone'], [{ l: 'z'.repeat(250) }, 'over 255 as JSON'],
      ['{x', 'text starting with {'], ['!x', 'text starting with !'], [[1], 'an array'],
    ]) await assert.rejects(hem.authorizePassword(null, 'keymgmt:list', { ctx }), bad, why);
  });
});

test('usesForce and the 409 of 64 limited tokens (FW 1.4): uses_limit, and the same login again with uses_force', async () => {
  await onFw14(async () => {
    const hem = mk();
    state.usesFull = true;
    try {
      await assert.rejects(hem.authorizePassword('correct horse', 'keymgmt:list', { ctx: { u: 3 } }), (e) => e.code === 'uses_limit' && e.status === 409);
      assert.equal(hem.tokens.length, 0, 'nothing cached, and the password was not remembered: the device did not take it');
      assert.ok(await hem.authorizePassword('correct horse', 'keymgmt:list', { ctx: { l: 'no u' } }), 'a ctx without u is not the limit');
      assert.ok(await hem.authorizePassword(null, 'keymgmt:list', { ctx: { u: 3 }, usesForce: true }));
      assert.equal(JSON.parse(Buffer.from(authPosts().at(-1).body.auth.split('.')[1], 'base64url').toString()).uses_force, true, 'a claim of the auth JWT');
    } finally { state.usesFull = false; }
  });
});

test('authorizeRemote on FW 1.4: require and ttl become ctx.uv / ctx.t of an object, a text ctx its label; 409 asks onUsesLimit', async () => {
  await onFw14(async () => {
    const hem = mk();
    const sentCtx = () => state.log.filter((e) => e.path === '/dev/api/auth/ext/request').at(-1).body.ctx;
    await hem.authorizeRemote('keymgmt:list', { pollInterval: 5, ctx: 'oidc', require: { uv: 'pin' }, ttl: 900 });
    assert.deepEqual(sentCtx(), { l: 'oidc', t: 900, uv: 'pin' });
    hem.clearKeys();
    await hem.authorizeRemote('keymgmt:list', { pollInterval: 5, ctx: 'oidc' });
    assert.equal(sentCtx(), 'oidc', 'nothing more asked: the text, which an older app shows too');
    hem.clearKeys();
    await assert.rejects(hem.authorizeRemote('keymgmt:list', { ctx: { uv: 'bio' }, require: { uv: 'pin' } }), (e) => e.code === 'invalid_arg', 'two answers for uv');

    state.usesFull = true;
    try {
      await assert.rejects(hem.authorizeRemote('keymgmt:list', { pollInterval: 5, ctx: { l: 'pay', u: 1 } }), (e) => e.code === 'uses_limit');
      let asked = 0;
      const token = await hem.authorizeRemote('keymgmt:list', { pollInterval: 5, ctx: { l: 'pay', u: 1 }, onUsesLimit: () => { asked++; return true; } });
      assert.ok(token);
      assert.equal(asked, 1);
      const tries = state.log.filter((e) => e.path === '/dev/api/auth/ext/token').slice(-2).map((e) => e.body);
      assert.deepEqual(tries.map((b) => b.uses_force), [undefined, true], 'the same approval, sent again with uses_force');
      assert.equal(tries[0].authreply, tries[1].authreply);
    } finally { state.usesFull = false; }
  });
});

test('pairing on FW 1.4: a ninth phone is too_many_phones (409 of ext/init); on 1.3 a 409 stays what it was', async () => {
  state.phonesFull = true;
  try {
    const hem = mk();
    const token = await hem.authorizePassword('correct horse', 'system:config');
    await assert.rejects(hem.registerExtAuth(token, { onQrCode: () => {} }), (e) => e.code === 'http_409', '1.3: busy');
    await onFw14(async () => {
      const hem14 = mk();
      const t14 = await hem14.authorizePassword('correct horse', 'system:config');
      await assert.rejects(hem14.registerExtAuth(t14, { onQrCode: () => {} }), (e) => e.code === 'too_many_phones' && e.status === 409);
    });
  } finally { state.phonesFull = false; }
});

test('firmware install on FW 1.4: check_fw hands over a challenge, the broker approves it, POST install_fw (DEV-530)', async () => {
  await onFw14(async () => {
    state.fwChallenge = true;
    try {
      const hem = mk();
      const token = await hem.authorizePassword('correct horse', 'system:config');
      await hem.uploadFirmware(token, new Uint8Array([1, 2, 3]));
      const check = await hem.waitFirmwareCheck(token, { pollInterval: 5 });
      assert.equal(check.nonce, state.fwNonce, 'the challenge, not true');
      await assert.rejects(hem.installFirmware(token), (e) => e.code === 'fw_approval_required', 'a GET would be 404');
      const checks = state.fwChecks;
      assert.deepEqual(await hem.installCheckedFirmware(token, check), { installing: true });
      assert.equal(state.fwChecks, checks, 'check_fw was not asked again in between (it would drop the challenge)');
      const validate = state.log.filter((e) => e.path === '/brk/firmware/validate').at(-1);
      assert.deepEqual(validate.body, check, 'the challenge went to the broker unchanged');
      const install = state.log.filter((e) => e.path === '/dev/api/system/upgrade/install_fw').at(-1);
      assert.deepEqual({ method: install.method, body: install.body }, { method: 'POST', body: { iss: 'api.encedo.com', response: `R-${check.nonce}` } });

      for (const [status, body, code] of [[400, { e: 'device' }, 'fw_device'], [403, {}, 'fw_not_allowed'], [404, {}, 'fw_unknown']]) {
        state.fwValidate = { status, body };
        await assert.rejects(hem.installCheckedFirmware(token, check), (e) => e.code === code && e.status === status, code);
      }
      state.fwValidate = { status: 500, body: {} };
      await assert.rejects(hem.installCheckedFirmware(token, check), (e) => e.code === 'http_500', 'anything else as it came');
      await assert.rejects(hem.installCheckedFirmware(token, null), (e) => e.code === 'invalid_arg');
    } finally { state.fwChallenge = false; state.fwValidate = null; }
  });
});

test('firmware install on FW 1.3: check_fw 200 without a body is true, and installCheckedFirmware is the GET of before', async () => {
  const hem = mk();
  const token = await hem.authorizePassword('correct horse', 'system:config');
  const asked = state.log.filter((e) => e.path === '/brk/firmware/validate').length;
  await hem.uploadFirmware(token, new Uint8Array([1, 2, 3]));
  const check = await hem.waitFirmwareCheck(token, { pollInterval: 5 });
  assert.equal(check, true);
  assert.deepEqual(await hem.installCheckedFirmware(token, check), { installing: true });
  assert.equal(state.log.filter((e) => e.path === '/dev/api/system/upgrade/install_fw').at(-1).method, 'GET');
  assert.equal(state.log.filter((e) => e.path === '/brk/firmware/validate').length, asked, 'no broker');
});

// ---- firmware 1.4: keys -------------------------------------------------------------

test('key mode on FW 1.4: a list of names in any order, DESCR_RO for every type; APPROVAL / POL / TYPED refused; 1.3 refuses DESCR_RO before the request', async () => {
  const sent = () => state.log.filter((e) => e.path === '/dev/api/keymgmt/create').at(-1).body;
  const badMode = (e) => e instanceof HemError && e.code === 'bad_mode';
  const hem13 = mk();
  const t13 = await hem13.authorizePassword('correct horse', 'keymgmt:gen');
  await hem13.createKeyPair(t13, 'k', 'SECP256R1', { mode: 'ExDSA,ECDH' });
  assert.equal(sent().mode, 'ECDH,ExDSA', 'written the way the table has it');
  await assert.rejects(hem13.createKeyPair(t13, 'k', 'AES256', { mode: 'DESCR_RO' }), (e) => e.code === 'fw_unsupported');
  for (const mode of ['APPROVAL', 'ExDSA,POL', 'TYPED', 'ECDH,ECDH', 'ECDH,', 'ExDSA,HPKE']) {
    await assert.rejects(hem13.createKeyPair(t13, 'k', 'SECP256R1', { mode }), badMode, mode);
  }
  await onFw14(async () => {
    const hem = mk();
    const token = await hem.authorizePassword('correct horse', 'keymgmt:gen');
    const key = await hem.createKeyPair(token, 'k', 'SECP256R1', { mode: 'DESCR_RO,ExDSA' });
    assert.equal(sent().mode, 'ExDSA,DESCR_RO');
    assert.ok(key.flags.includes('DESCR_RO'));
    await hem.createKeyPair(token, 'k', 'AES256', { mode: 'DESCR_RO' });
    assert.equal(sent().mode, 'DESCR_RO', 'a type that takes no mode takes DESCR_RO alone');
  });
});

test('createKeyPair on FW 1.4: nbf / exp and a policy with approvers, only for a key that just signs; never dropped by import or derive', async () => {
  const A = 'e5f323c96941a06e618cba0dbce2a7e5', B = '80ecd264ae9f65d77f444a25e6bff67c';
  const sent = () => state.log.filter((e) => e.path === '/dev/api/keymgmt/create').at(-1).body;
  const bad = (e) => e instanceof HemError && e.code === 'invalid_arg';
  await onFw14(async () => {
    const hem = mk();
    const token = await hem.authorizePassword('correct horse', ['keymgmt:gen', 'keymgmt:imp']);
    const key = await hem.createKeyPair(token, 'Contracts', 'ED25519', { nbf: 1798761600, exp: 1830297600, policy: { approvers: [A, B] } });
    assert.deepEqual({ nbf: sent().nbf, exp: sent().exp, policy: sent().policy }, { nbf: 1798761600, exp: 1830297600, policy: { approvers: [A, B] } });
    assert.deepEqual(key.policy, { approvers: [A, B] });
    assert.equal(key.enabled, true);
    assert.deepEqual([key.nbf, key.exp], [1798761600, 1830297600]);
    assert.ok(['APPROVAL', 'POL', 'DESCR_RO'].every((f) => key.flags.includes(f)));
    for (const [type, mode] of [['SECP256R1', 'ExDSA'], ['ED448', null], ['MLDSA65', null], ['ED25519', 'ExDSA']]) {
      await hem.createKeyPair(token, 'sig', type, { mode, policy: { approvers: [A] } });
    }
    for (const [type, mode, why] of [['CURVE25519', null, 'agrees keys'], ['ED25519', 'ECDH,ExDSA', 'Ed25519 with ECDH'], ['SECP256R1', 'ECDH,ExDSA', 'both'], ['AES256', null, 'a secret']]) {
      await assert.rejects(hem.createKeyPair(token, 'x', type, { mode, policy: { approvers: [A] } }), bad, why);
    }
    for (const policy of [{ approvers: [] }, { approvers: Array.from({ length: 9 }, (_, i) => String(i).padStart(32, '0')) }, { approvers: [A, A] }, { approvers: ['zz'] }, { approvers: [A], quorum: 2 }]) {
      await assert.rejects(hem.createKeyPair(token, 'x', 'ED25519', { policy }), bad, JSON.stringify(policy));
    }
    for (const [nbf, exp] of [[0, null], [null, 2147483648], [1830297600, 1798761600], [1.5, null]]) {
      await assert.rejects(hem.createKeyPair(token, 'x', 'ED25519', { nbf, exp }), bad, `${nbf} ${exp}`);
    }
    await assert.rejects(hem.importPublicKey(token, 'x', 'ED25519', new Uint8Array(32), { policy: { approvers: [A] } }), bad, 'import: never dropped');
    await assert.rejects(hem.deriveKey(token, 'x', 'ED25519', A, { extKid: B, policy: { approvers: [A] } }), bad, 'derive: never dropped');
    await hem.importPublicKey(token, 'x', 'ED25519', new Uint8Array(32), { exp: 1830297600 });
    assert.equal(state.log.filter((e) => e.path === '/dev/api/keymgmt/import').at(-1).body.exp, 1830297600);
  });
  const hem13 = mk();
  const t13 = await hem13.authorizePassword('correct horse', 'keymgmt:gen');
  const creates = state.log.filter((e) => e.path === '/dev/api/keymgmt/create').length;
  await assert.rejects(hem13.createKeyPair(t13, 'x', 'ED25519', { policy: { approvers: [A, B] } }), (e) => e.code === 'fw_unsupported', '1.3 would ignore it');
  await assert.rejects(hem13.createKeyPair(t13, 'x', 'ED25519', { exp: 1830297600 }), (e) => e.code === 'fw_unsupported');
  assert.equal(state.log.filter((e) => e.path === '/dev/api/keymgmt/create').length, creates, 'nothing sent');
});

test('updateKey: the options form with enabled (FW 1.4), and the older form works as before', async () => {
  const kid = '00112233445566778899aabbccddeeff';
  const sent = () => state.log.filter((e) => e.path === '/dev/api/keymgmt/update').at(-1).body;
  const hem13 = mk();
  const t13 = await hem13.authorizePassword('correct horse', 'keymgmt:upd');
  await hem13.updateKey(t13, kid, 'renamed', 'new descr');
  assert.deepEqual(sent(), { kid, label: 'renamed', descr: b64(strBytes('new descr')) }, 'the older form');
  await hem13.updateKey(t13, kid, { descr: null });
  assert.deepEqual(sent(), { kid, descr: '' });
  await assert.rejects(hem13.updateKey(t13, kid, { enabled: false }), (e) => e.code === 'fw_unsupported');
  await assert.rejects(hem13.updateKey(t13, kid, { label: 'x' }, 'y'), (e) => e.code === 'invalid_arg', 'not both forms at once');
  await assert.rejects(hem13.updateKey(t13, kid, {}), (e) => e.code === 'invalid_arg');
  await onFw14(async () => {
    const hem = mk();
    const token = await hem.authorizePassword('correct horse', 'keymgmt:upd');
    await hem.updateKey(token, kid, { enabled: false });
    assert.deepEqual(sent(), { kid, enabled: false });
    await hem.updateKey(token, kid, { label: 'back', enabled: true });
    assert.deepEqual(sent(), { kid, label: 'back', enabled: true });
    await assert.rejects(hem.updateKey(token, kid, { enabled: 'no' }), (e) => e.code === 'invalid_arg');
  });
});

test('whyRefused (FW 1.4): disabled, before nbf, after exp, or a policy - read from the key', async () => {
  const kid = '00112233445566778899aabbccddeeff';
  const now = Math.floor(Date.now() / 1000);
  const hem = mk();
  const token = await hem.authorizePassword('correct horse', 'keymgmt:get');
  try {
    for (const [extra, reason] of [
      [{ enabled: false, nbf: now + 99 }, 'disabled'], [{ nbf: now + 99 }, 'not_yet_valid'], [{ exp: now - 1 }, 'expired'],
      [{ policy: { approvers: ['e5f323c96941a06e618cba0dbce2a7e5'] } }, 'approval'], [{}, null],
    ]) {
      state.keyExtra = extra;
      const r = await hem.whyRefused(token, kid);
      assert.equal(r.reason, reason, JSON.stringify(extra));
      assert.equal(r.key.enabled, extra.enabled !== false);
    }
  } finally { state.keyExtra = null; }
});

test('initialize: csr_key p-384 and the policies that close the upgrade paths need FW 1.4 (1.3 would ignore them)', async () => {
  const hem = mk();
  for (const cfg of [{ csr_key: 'p-384' }, { policy: ['fw_upgrade_disabled'] }, { policy: ['usbmode_disabled'] }]) {
    await assert.rejects(hem.initialize({ mnemonic: await generateMnemonic() }, 'user-password', cfg), (e) => e.code === 'fw_unsupported', JSON.stringify(cfg));
  }
  await onFw14(async () => {
    await mk().initialize({ mnemonic: await generateMnemonic() }, 'user-password', { csr_key: 'p-384', policy: ['fw_upgrade_disabled'] });
    assert.equal(state.initCfg.csr_key, 'p-384');
  });
});

// ---- firmware 1.4: crypto, attestation, log ------------------------------------------

test('crypto/mac (FW 1.4): CMAC and GMAC, the GMAC iv handed back for the verify; checked before the request; 1.3 refuses', async () => {
  const kid = '00112233445566778899aabbccddeeff';
  const sent = () => state.log.filter((e) => e.path === '/dev/api/crypto/mac').at(-1).body;
  const bad = (e) => e instanceof HemError && e.code === 'invalid_arg';
  await onFw14(async () => {
    const hem = mk();
    const token = await hem.authorizePassword('correct horse', `keymgmt:use:${kid}`);
    const c = await hem.mac(token, kid, 'hello', 'AES256-CMAC');
    assert.deepEqual(c, { mac: new Uint8Array(16).fill(7), iv: null });
    assert.deepEqual(sent(), { kid, alg: 'AES256-CMAC', msg: b64(strBytes('hello')) });
    const g = await hem.mac(token, kid, 'hello', 'AES128-GMAC', { pubkey: new Uint8Array(32), hkdfCtx: 'ctx-1' });
    assert.equal(g.iv.length, 12);
    assert.equal(sent().hkdf_ctx, b64(strBytes('ctx-1')));
    assert.equal(await hem.macVerify(token, kid, 'hello', g.mac, 'AES128-GMAC', { iv: g.iv }), true);
    assert.equal(sent().iv, b64(g.iv));
    assert.equal(await hem.macVerify(token, kid, 'hello', new Uint8Array(16), 'AES256-CMAC'), false);
    await assert.rejects(hem.mac(token, kid, 'x', 'AES256-ECB'), bad);
    await assert.rejects(hem.mac(token, kid, new Uint8Array(2049), 'AES256-CMAC'), bad);
    await assert.rejects(hem.macVerify(token, kid, 'x', g.mac, 'AES128-GMAC'), bad, 'GMAC verify needs the iv');
    await assert.rejects(hem.macVerify(token, kid, 'x', g.mac, 'AES256-CMAC', { iv: g.iv }), bad, 'an iv is for GMAC');
    await assert.rejects(hem.macVerify(token, kid, 'x', new Uint8Array(15), 'AES256-CMAC'), bad);
    await assert.rejects(hem.mac(token, kid, 'x', 'AES256-CMAC', { pubkey: new Uint8Array(32), hkdfCtx: 'encedo-x' }), bad, 'the reserved prefix');
  });
  const hem13 = mk();
  const t13 = await hem13.authorizePassword('correct horse', `keymgmt:use:${kid}`);
  await assert.rejects(hem13.mac(t13, kid, 'x', 'AES256-CMAC'), (e) => e.code === 'fw_unsupported');
  assert.deepEqual(REQUIRED_SCOPES.mac(kid), [`keymgmt:use:${kid}`]);
});

test('KMAC (FW 1.4): customization and len in hmacHash, customization in hmacVerify; refused with other algs and on 1.3', async () => {
  const kid = '00112233445566778899aabbccddeeff';
  const sent = (p) => state.log.filter((e) => e.path === `/dev/api/crypto/hmac/${p}`).at(-1).body;
  const bad = (e) => e instanceof HemError && e.code === 'invalid_arg';
  await onFw14(async () => {
    const hem = mk();
    const token = await hem.authorizePassword('correct horse', `keymgmt:use:${kid}`);
    await hem.hmacHash(token, kid, 'm', { alg: 'KMAC256', customization: 'app', len: 32 });
    assert.deepEqual(sent('hash'), { kid, msg: b64(strBytes('m')), alg: 'KMAC256', customization: b64(strBytes('app')), len: 32 });
    await hem.hmacVerify(token, kid, 'm', new Uint8Array(32), { alg: 'KMAC128', customization: 'app' });
    assert.equal(sent('verify').customization, b64(strBytes('app')));
    await assert.rejects(hem.hmacHash(token, kid, 'm', { alg: 'SHA2-256', len: 32 }), bad, 'len is KMAC only');
    await assert.rejects(hem.hmacHash(token, kid, 'm', { alg: 'KMAC128', len: 15 }), bad);
    await assert.rejects(hem.hmacHash(token, kid, 'm', { alg: 'KMAC128', customization: new Uint8Array(129) }), bad);
    await assert.rejects(hem.hmacVerify(token, kid, 'm', new Uint8Array(32), { alg: 'KMAC128', len: 32 }), bad, 'verify takes the length of mac');
  });
  const hem13 = mk();
  const t13 = await hem13.authorizePassword('correct horse', `keymgmt:use:${kid}`);
  await assert.rejects(hem13.hmacHash(t13, kid, 'm', { alg: 'KMAC256' }), (e) => e.code === 'fw_unsupported');
});

test('AES-KWP (FW 1.4): any length 1..2048 to wrap, at least 16 to unwrap, no iv; 1.3 refuses', async () => {
  const kid = '00112233445566778899aabbccddeeff';
  const bad = (e) => e instanceof HemError && e.code === 'invalid_arg';
  await onFw14(async () => {
    const hem = mk();
    const token = await hem.authorizePassword('correct horse', `keymgmt:use:${kid}`);
    await hem.cipherWrap(token, kid, new Uint8Array(5), { alg: 'AES256-KWP' });
    assert.equal(state.log.filter((e) => e.path === '/dev/api/crypto/cipher/wrap').at(-1).body.alg, 'AES256-KWP');
    assert.equal((await hem.cipherUnwrap(token, kid, new Uint8Array(16), { alg: 'AES256-KWP' })).length, 5, 'the original length');
    await assert.rejects(hem.cipherWrap(token, kid, new Uint8Array(5), { alg: 'AES256-KWP', iv: new Uint8Array(8) }), bad, 'no iv');
    await assert.rejects(hem.cipherUnwrap(token, kid, new Uint8Array(15), { alg: 'AES128-KWP' }), bad);
  });
  const hem13 = mk();
  const t13 = await hem13.authorizePassword('correct horse', `keymgmt:use:${kid}`);
  await assert.rejects(hem13.cipherWrap(t13, kid, new Uint8Array(5), { alg: 'AES256-KWP' }), (e) => e.code === 'fw_unsupported');
});

test('attestation scope (FW 1.4): prepare and attest send it; checked whole; a token limited by it verifies without the blocks it leaves out', async () => {
  const kid = '00112233445566778899aabbccddeeff';
  const bad = (e) => e instanceof HemError && e.code === 'invalid_arg';
  await onFw14(async () => {
    const { request } = await Attest.prepare({ aud: 'bank', kid, scope: ['key', 'assurance', 'auth'] });
    assert.deepEqual(request.scope, ['key', 'assurance', 'auth']);
    const hem = mk();
    const token = await hem.authorizePassword('correct horse', `keymgmt:use:${kid}`);
    await hem.attest(token, request);
    assert.deepEqual(state.log.filter((e) => e.path === '/dev/api/system/config/attestation').at(-1).body.scope, ['key', 'assurance', 'auth']);
    for (const [scope, k] of [[['key'], null], [['metadata'], null], [['device', 'assurance'], kid], [[], kid], [['host', 'host'], kid], [['nope'], kid]]) {
      await assert.rejects(hem.attest(token, { ...request, kid: k, scope }), bad, JSON.stringify(scope));
    }
  });
  const hem13 = mk();
  const t13 = await hem13.authorizePassword('correct horse', 'keymgmt:list');
  const { request: r13 } = await Attest.prepare({ aud: 'bank', scope: ['device'] });
  await assert.rejects(hem13.attest(t13, r13), (e) => e.code === 'fw_unsupported');

  // the token: scope names its blocks; the device block only with device (whole) or assurance (alone)
  const { state: st } = await Attest.prepare({ aud: 'bank' });
  const now = Math.floor(Date.now() / 1000);
  const tok = (tamper) => deviceToken({ state: st, iat: now, tamper }).then((t) => t.jwt);
  const hostOnly = await Attest.verify(await tok((b) => { delete b.device; b.scope = ['host']; b.host = { hostname: 'ann.ence.do', allow_bridge: false }; }), st);
  assert.deepEqual(hostOnly.failed, []);
  assert.deepEqual(hostOnly.scope, ['host']);
  const assurance = await Attest.verify(await tok((b) => { b.device = { assurance: 'hard' }; b.scope = ['assurance']; }), st);
  assert.deepEqual(assurance.failed, []);
  const noDevice = await Attest.verify(await tok((b) => { delete b.device; b.scope = ['device']; }), st);
  assert.ok(noDevice.failed.includes('device'), 'device named but absent');
  const noHost = await Attest.verify(await tok((b) => { b.scope = ['device', 'host']; }), st);
  assert.ok(noHost.failed.includes('scope'), 'host named but absent');
  const auth = await Attest.verify(await tok((b) => { b.auth = { v: 1, iat: now - 2, age: 2, mth: 'pwd', tts: true, ctx: { l: 'pay', u: 1 }, exp: now + 60, left: 0 }; }), st);
  assert.deepEqual(auth.failed, []);
  assert.deepEqual([auth.auth.ctx, auth.auth.exp, auth.auth.left], [{ l: 'pay', u: 1 }, now + 60, 0]);
  const badAuth = await Attest.verify(await tok((b) => { b.auth = { v: 1, iat: now, age: 0, mth: 'pwd', tts: true, left: -1 }; }), st);
  assert.ok(badAuth.failed.includes('auth'));
});

test('create / derive with attest and derive with kem (FW 1.4): sent as the device takes them; the attestation or why there is none', async () => {
  const kid = '00112233445566778899aabbccddeeff', kemKid = 'ffeeddccbbaa99887766554433221100';
  const bad = (e) => e instanceof HemError && e.code === 'invalid_arg';
  const nonce = new Uint8Array(32).fill(3);
  await onFw14(async () => {
    const hem = mk();
    const token = await hem.authorizePassword('correct horse', ['keymgmt:gen', 'keymgmt:derive', `keymgmt:use:${kemKid}`]);
    const key = await hem.createKeyPair(token, 'k', 'ED25519', { attest: { nonce, aud: 'bank', scope: ['key'], popArgs: {} } });
    assert.equal(key.attestation, 'eyJ.att.sig');
    assert.deepEqual(state.log.filter((e) => e.path === '/dev/api/keymgmt/create').at(-1).body.attest, { nonce: b64(nonce), aud: 'bank', scope: ['key'], pop_args: {} });
    state.attestFails = true;
    try {
      const k2 = await hem.createKeyPair(token, 'k', 'ED25519', { attest: { nonce, aud: 'bank' } });
      assert.deepEqual([k2.attestation, k2.attestationError], [null, 'attestation failed'], 'stored, without a token');
    } finally { state.attestFails = false; }
    await assert.rejects(hem.createKeyPair(token, 'k', 'ED25519', { attest: { nonce: new Uint8Array(8), aud: 'bank' } }), bad);

    await hem.deriveKey(token, 'h', 'AES256', kid, { extKid: kid, kem: { kid: kemKid, ct: new Uint8Array(1088) } });
    assert.deepEqual(state.log.filter((e) => e.path === '/dev/api/keymgmt/derive').at(-1).body.kem, { kid: kemKid, ct: b64(new Uint8Array(1088)) });
    await assert.rejects(hem.deriveKey(token, 'h', 'AES256', kid, { extKid: kid, kem: { kid: kemKid, ct: new Uint8Array(1000) } }), bad);
  });
  assert.deepEqual(REQUIRED_SCOPES.deriveKey('h', 'AES256', kid, { kem: { kid: kemKid } }), [['keymgmt:derive', `keymgmt:use:${kemKid}`], ['keymgmt:gen', `keymgmt:use:${kemKid}`]], 'one token holding both');
  assert.deepEqual(REQUIRED_SCOPES.deriveKey('h', 'AES256', kid, {}), ['keymgmt:derive', 'keymgmt:gen']);
  const hem13 = mk();
  const t13 = await hem13.authorizePassword('correct horse', 'keymgmt:gen');
  await assert.rejects(hem13.createKeyPair(t13, 'k', 'ED25519', { attest: { nonce, aud: 'bank' } }), (e) => e.code === 'fw_unsupported');
});

test('parseSignLogEntry (FW 1.4, DEV-551): the KID, the digest and the ctx of a signature entry; a 1.3 entry is the KID alone', () => {
  const kid = Buffer.from('00112233445566778899aabbccddeeff', 'hex');
  const digest = nodeCrypto.createHash('sha256').update('invoice 7').digest();
  const ctx = Buffer.from('{"h":"x","l":"invoice 7","u":1}');
  const entry = Buffer.concat([kid, Buffer.from([1, 32]), digest, Buffer.from([ctx.length]), ctx, Buffer.from([9, 9])]);
  const r = parseSignLogEntry(Buffer.from(entry).toString('base64url'));
  assert.equal(r.kid, '00112233445566778899aabbccddeeff');
  assert.deepEqual(Buffer.from(r.digest), digest);
  assert.deepEqual(r.ctx, { h: 'x', l: 'invoice 7', u: 1 }, 'later fields ignored');
  const text = parseSignLogEntry(new Uint8Array(Buffer.concat([kid, Buffer.from([1, 0, 4]), Buffer.from('oidc')])));
  assert.deepEqual([text.digest, text.ctx], [null, 'oidc']);
  assert.deepEqual(parseSignLogEntry(new Uint8Array(kid)), { kid: '00112233445566778899aabbccddeeff', version: null, digest: null, ctx: null });
  assert.equal(parseSignLogEntry(new Uint8Array(4)), null);
});

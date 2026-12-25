/**
 * hem-sdk.js -- Encedo HEM SDK (browser + Node.js)
 *
 * A dependency-free client for the Encedo HEM hardware security device.
 *
 *   HEM     -- the device: authentication (password, mobile push), provisioning,
 *              pairing, key management, /api/crypto/*, system, upgrade, storage,
 *              audit log. Everything a device behind an air gap can do works
 *              without the broker.
 *   Broker  -- the Encedo backend (api.encedo.com): check-in, push events,
 *              pairing sessions, paired-authenticator lists, downloads, *.ence.do
 *              domains and TLS, provisioning, key sharing. One method per
 *              endpoint; HEM composes them with device calls.
 *   Attest  -- attestation: the token and its proof of possession (pure Web
 *              Crypto), the device certificate chain, attest.encedo.com.
 *   verifyLog, jwtParse -- pure helpers.
 *
 * Requires: Chrome 113+ / Firefox 130+ (X25519 in Web Crypto API), Node.js 18+
 * Dependencies: none (pure Web Crypto + fetch)
 */

// --- Constants ----------------------------------------------------------------

const PBKDF2_ITERATIONS = 600_000;

// PKCS8 DER prefix for a 32-byte X25519 private key (RFC 8410)
// SEQUENCE { version=0, AlgorithmIdentifier OID 1.3.101.110, privateKey OCTET STRING { OCTET STRING { <32 bytes> } } }
const X25519_PKCS8_PREFIX = new Uint8Array([
  0x30, 0x2e,
  0x02, 0x01, 0x00,
  0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e,
  0x04, 0x22, 0x04, 0x20,
]);

// X25519 base point u=9 (little-endian, 32 bytes).
// X25519(seed, basePoint) = public key corresponding to seed.
const X25519_BASE_POINT = new Uint8Array(32);
X25519_BASE_POINT[0] = 9;

// Import raw 32-byte seed as an X25519 private CryptoKey via PKCS8 wrapper.
// Algorithm: "X25519" (standalone, not ECDH+namedCurve) -- as per Web Crypto reference.
async function x25519PrivKey(seedBytes) {
  const pkcs8 = new Uint8Array(X25519_PKCS8_PREFIX.length + 32);
  pkcs8.set(X25519_PKCS8_PREFIX);
  pkcs8.set(seedBytes, X25519_PKCS8_PREFIX.length);
  return crypto.subtle.importKey('pkcs8', pkcs8, 'X25519', false, ['deriveBits']);
}

// Import raw 32-byte value as an X25519 public CryptoKey.
async function x25519PubKey(rawBytes) {
  return crypto.subtle.importKey('raw', rawBytes, 'X25519', false, []);
}

// Compute X25519(privKey, pubKeyBytes) -> 32-byte Uint8Array.
// Works for both: shared-secret (remote pubkey) and public-key derivation (base point u=9).
async function x25519(privKey, pubKeyBytes) {
  const pub = await x25519PubKey(pubKeyBytes);
  const bits = await crypto.subtle.deriveBits({ name: 'X25519', public: pub }, privKey, 256);
  return new Uint8Array(bits);
}

// --- Base64 helpers -----------------------------------------------------------

function toB64(bytes) {
  return btoa(String.fromCharCode(...bytes));
}
function toB64url(bytes) {
  return toB64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function fromB64(b64) {
  return Uint8Array.from(atob(b64.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
}

function strToBytes(s) {
  return new TextEncoder().encode(s);
}

/** The length the firmware sees for a text field: bytes of its UTF-8, not JS (UTF-16) characters. */
function inUtf8Len(s, min, max) {
  const n = strToBytes(String(s)).length;
  return n >= min && n <= max;
}

// --- JWT helpers --------------------------------------------------------------

/** Decode a JWT payload without verifying it (scope, exp, sub...). Returns null on malformed input. */
/**
 * The pairing code a person compares on the Manager and on the phone: six
 * digits from SHA-256 of "encedo-pair-code" followed by the phone's `reply`
 * (the JWT it sent back for the QR code), first four bytes big-endian, mod
 * 10^6. Both ends have the `reply` before the pairing is closed - the phone
 * made it, the Manager gets it from the broker - and it carries the phone's
 * key and this pairing's jti, so a phone that scanned the QR code in someone
 * else's place shows a different code. The Encedo Authenticator computes the
 * same (src-tauri/crates/protocol, `pairing_code`).
 *
 * @param {string} reply  The phone's reply as the broker hands it over
 * @returns {Promise<string>}  Six digits, '000000'..'999999'
 */
async function pairingCode(reply) {
  const d = await sha256(strToBytes('encedo-pair-code' + reply));
  const n = ((d[0] << 24) | (d[1] << 16) | (d[2] << 8) | d[3]) >>> 0;
  return String(n % 1_000_000).padStart(6, '0');
}

/**
 * `ctx.h` of a token for one message (FW 1.4, DEV-559): the base64 SHA-256 of
 * the bytes that go into `msg` of exdsaSign / mldsaSign - pass the same `data`.
 * When `msg` is itself a digest (alg ECDSA, HashML-DSA) or an external mu, that
 * digest is what is hashed here. A string is UTF-8, as everywhere in the SDK.
 *
 * @param {Uint8Array|string} data
 * @returns {Promise<string>}
 */
async function messageHash(data) {
  return toB64(await sha256(typeof data === 'string' ? strToBytes(data) : data));
}

function jwtParse(jwt) {
  try {
    const parts = jwt.split('.');
    if (parts.length !== 3) return null;
    // the payload is UTF-8: atob alone gives one char per byte, so "ą" in a ctx came back as "Ä\x85"
    const bin = atob(parts[1].replace(/-/g, '+').replace(/_/g, '/'));
    return JSON.parse(new TextDecoder().decode(Uint8Array.from(bin, (c) => c.charCodeAt(0))));
  } catch { return null; }
}

// --- HEM Errors ---------------------------------------------------------------

class HemError extends Error {
  constructor(message, { code = 'unknown', status = 0, data = null } = {}) {
    super(message);
    this.name = 'HemError';
    this.code = code;
    this.status = status;
    this.data = data;
  }
}

// --- HTTP transport -----------------------------------------------------------
//
// One entry point for every request the SDK makes, to the device and to the
// broker alike. JSON in, JSON out by default. `binary` sends a raw Uint8Array as
// application/octet-stream (firmware / UI upgrade); `bytes` returns the response
// body as a Uint8Array (downloads). `signal` / `timeoutMs` cancel the request
// itself, not merely the wait for it. `onProgress(loaded, total)` reports upload
// progress -- browser only, through XMLHttpRequest, which fetch cannot do.
// `withStatus` returns { status, headers, data } instead of `data`, so a caller
// can tell a 202 "still pending" from a 200 "done" without a second request.
// Non-2xx responses throw HemError.

async function httpRequest(method, url, {
  body = null, token = null, binary = false, filename = null, bytes = false,
  signal = null, timeoutMs = 0, onProgress = null, withStatus = false,
  debug = false, tag = 'HEM',
} = {}) {
  let headers, payload;
  if (binary) {
    headers = { 'Content-Type': 'application/octet-stream' };
    if (filename) headers['Content-Disposition'] = `attachment; filename="${filename}"`;
    payload = body;                                    // Uint8Array -- sent as-is
  } else {
    headers = { 'Content-Type': 'application/json' };
    payload = body !== null ? JSON.stringify(body) : null;
  }
  if (token) headers['Authorization'] = 'Bearer ' + token;

  if (debug) {
    console.debug(`[${tag}] ->`, method, url);
    console.debug(`[${tag}] req headers:`, JSON.stringify(headers));
    console.debug(`[${tag}] req body:`, binary
      ? `(binary, ${payload?.length ?? 0} bytes)`
      : (payload ?? '(none)'));
  }

  // In Node.js every request goes through https.request on a connection of
  // its own. undici (the built-in fetch) sends bodies chunked, which the HEM
  // answers with 411, and keeps connections in a pool: the HEM closes some
  // after the answer while still saying keep-alive (a log file, a 409), and
  // the next request on that socket fails as a network error.
  const isNode = typeof process !== 'undefined' && process.versions?.node;

  let status, resHeaders, data;

  if (isNode) {
    ({ status, headers: resHeaders, data } = await requestNode(method, url, headers, payload, { signal, timeoutMs, bytes, debug, tag }));
  } else if (onProgress && typeof XMLHttpRequest !== 'undefined') {
    ({ status, headers: resHeaders, data } = await requestXhr(method, url, headers, payload, { signal, timeoutMs, onProgress, bytes }));
  } else {
    const fetchOpts = { method, headers };
    if (payload !== null) fetchOpts.body = payload;
    const abort = abortSignalFor(signal, timeoutMs);
    if (abort) fetchOpts.signal = abort;

    let res;
    try {
      res = await fetch(url, fetchOpts);
    } catch (e) {
      // A cancelled request is not an unreachable device, and a caller that
      // cannot tell them apart will report the wrong thing to a user. Without
      // this they all arrive as `network`.
      if (e?.name === 'TimeoutError') throw new HemError(`Request timeout after ${timeoutMs} ms`, { code: 'timeout' });
      if (e?.name === 'AbortError') throw new HemError('Request aborted', { code: 'aborted' });
      throw new HemError(`Network error: ${e.message}`, { code: 'network' });
    }

    status = res.status;
    resHeaders = Object.fromEntries(res.headers.entries());
    const ct = res.headers.get('content-type') ?? '';
    if (bytes && res.ok) {
      data = new Uint8Array(await res.arrayBuffer());
    } else if (ct.includes('json')) {
      try { data = await res.json(); } catch { data = null; }
    } else {
      data = await res.text();
    }
  }

  if (debug) {
    console.debug(`[${tag}] <- status:`, status);
    console.debug(`[${tag}] res headers:`, JSON.stringify(resHeaders));
    console.debug(`[${tag}] res body:`, bytes && data instanceof Uint8Array ? `(binary, ${data.length} bytes)` : JSON.stringify(data));
  }

  if (status < 200 || status >= 300) {
    throw new HemError(
      `${tag} ${method} ${url} -> HTTP ${status}`,
      { code: `http_${status}`, status, data }
    );
  }
  return withStatus ? { status, headers: resHeaders, data } : data;
}

/**
 * The signal a request should run under: the caller's, a deadline, or both.
 *
 * `timeoutMs` exists because the alternative callers reach for is racing the
 * promise against a timer -- which stops WAITING for the request without
 * stopping the request. A page that polls an absent device that way
 * accumulates one open connection per attempt, and they all complete at once
 * when the device appears.
 */
function abortSignalFor(signal, timeoutMs) {
  if (!timeoutMs) return signal ?? null;
  const deadline = AbortSignal.timeout(timeoutMs);
  if (!signal) return deadline;
  return typeof AbortSignal.any === 'function' ? AbortSignal.any([signal, deadline]) : signal;
}

// Browser upload with progress. fetch() has no upload progress events, so a
// firmware image going to the device over a slow link would sit behind a
// spinner for minutes; XMLHttpRequest reports every chunk.
function requestXhr(method, url, headers, payload, { signal = null, timeoutMs = 0, onProgress = null, bytes = false } = {}) {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open(method, url, true);
    for (const [k, v] of Object.entries(headers)) xhr.setRequestHeader(k, v);
    if (timeoutMs) xhr.timeout = timeoutMs;
    if (bytes) xhr.responseType = 'arraybuffer';
    if (onProgress) xhr.upload.onprogress = (e) => { if (e.lengthComputable) onProgress(e.loaded, e.total); };
    xhr.onload = () => {
      const resHeaders = {};
      for (const line of xhr.getAllResponseHeaders().trim().split(/[\r\n]+/)) {
        const i = line.indexOf(':');
        if (i > 0) resHeaders[line.slice(0, i).trim().toLowerCase()] = line.slice(i + 1).trim();
      }
      let data;
      if (bytes) {
        data = new Uint8Array(xhr.response);
      } else {
        data = xhr.responseText;
        if ((resHeaders['content-type'] ?? '').includes('json')) {
          try { data = JSON.parse(data); } catch { data = null; }
        }
      }
      resolve({ status: xhr.status, headers: resHeaders, data });
    };
    xhr.onerror = () => reject(new HemError('Network error', { code: 'network' }));
    xhr.ontimeout = () => reject(new HemError(`Request timeout after ${timeoutMs} ms`, { code: 'timeout' }));
    xhr.onabort = () => reject(new HemError('Request aborted', { code: 'aborted' }));
    if (signal) {
      if (signal.aborted) { reject(new HemError('Request aborted', { code: 'aborted' })); return; }
      signal.addEventListener('abort', () => xhr.abort(), { once: true });
    }
    xhr.send(payload);
  });
}

// Node.js-specific HTTP request using https.request (sets Content-Length explicitly)
async function requestNode(method, url, headers, body, { signal = null, timeoutMs = 0, bytes = false, debug = false, tag = 'HEM' } = {}) {
  const { default: https } = await import('node:https');
  const { default: http } = await import('node:http');
  const { URL: NodeURL } = await import('node:url');

  const parsed = new NodeURL(url);
  // body is a JSON string, a Uint8Array (binary upload) or null -- normalise to Buffer
  const payloadBuf = body === null ? null : typeof body === 'string' ? Buffer.from(body, 'utf8') : Buffer.from(body);
  const reqHeaders = { ...headers };
  if (payloadBuf) reqHeaders['Content-Length'] = payloadBuf.length.toString();
  else delete reqHeaders['Content-Type'];

  if (debug) {
    console.debug(`[${tag}] reqNode headers sent:`, JSON.stringify(reqHeaders));
  }

  return new Promise((resolve, reject) => {
    const lib = parsed.protocol === 'https:' ? https : http;
    const req = lib.request({
      method,
      hostname: parsed.hostname,
      port: parsed.port || (parsed.protocol === 'https:' ? 443 : 80),
      path: parsed.pathname + parsed.search,
      headers: reqHeaders,
      agent: false,   // fresh TLS connection per request (HSM doesn't pool)
      // No default limit, as with fetch: ML-DSA signing waits up to 30 s for
      // the engine and a firmware upload over a slow link takes longer still.
      ...(timeoutMs ? { timeout: timeoutMs } : {}),
    }, (res) => {
      const chunks = [];
      res.on('data', chunk => chunks.push(chunk));
      res.on('end', () => {
        const buf = Buffer.concat(chunks);
        const raw = buf.toString('utf8');
        if (debug) console.debug(`[${tag}] res status:`, res.statusCode, bytes ? `(${buf.length} bytes)` : `raw: ${raw}`);
        const resHeaders = res.headers;
        let data;
        const ct = res.headers['content-type'] ?? '';
        if (bytes && res.statusCode >= 200 && res.statusCode < 300) {
          data = new Uint8Array(buf);
        } else if (!buf.length) {
          data = null;                                // an empty body, as fetch gives it
        } else if (ct.includes('json')) {
          try { data = JSON.parse(raw); } catch { data = raw; }
        } else {
          data = raw;
        }
        resolve({ status: res.statusCode, headers: resHeaders, data });
      });
    });
    req.on('timeout', () => {
      req.destroy();
      reject(new HemError(`Request timeout after ${timeoutMs} ms`, { code: 'timeout' }));
    });
    req.on('error', e => {
      if (debug) console.debug(`[${tag}] req error:`, e.message);
      reject(new HemError(`Network error: ${e.message}`, { code: 'network' }));
    });
    // The caller's signal has to reach the socket here as well, or the same
    // call is cancellable in a browser and not in Node.
    if (signal) {
      const onAbort = () => { req.destroy(); reject(new HemError('Request aborted', { code: 'aborted' })); };
      if (signal.aborted) { onAbort(); return; }
      signal.addEventListener('abort', onAbort, { once: true });
      req.on('close', () => signal.removeEventListener('abort', onAbort));
    }
    if (payloadBuf) req.write(payloadBuf);
    req.end();
  });
}

// Wait, unless the caller cancels first. Cancelling rejects with the same
// `aborted` HemError a cancelled request produces, so one catch handles both.
/**
 * Call `step` every `pollInterval` ms until it answers something other than
 * null, or `pollTimeout` passes (HemError `timeout`), or `signal` cancels.
 */
async function pollUntil(step, timeoutMessage, { pollInterval = 2_000, pollTimeout = 60_000, onPending = null, signal = null } = {}) {
  const deadline = Date.now() + pollTimeout;
  while (Date.now() < deadline) {
    const result = await step();
    if (result !== null) return result;
    if (onPending) onPending();
    await sleep(pollInterval, signal);
  }
  throw new HemError(timeoutMessage, { code: 'timeout' });
}

function sleep(ms, signal = null) {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) { reject(new HemError('Request aborted', { code: 'aborted' })); return; }
    const onAbort = () => { clearTimeout(t); reject(new HemError('Request aborted', { code: 'aborted' })); };
    const t = setTimeout(() => { signal?.removeEventListener('abort', onAbort); resolve(); }, ms);
    signal?.addEventListener('abort', onAbort, { once: true });
  });
}

async function sha256(bytes) {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
}

function bytesEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

/** A 32-byte seed -> X25519 key pair: non-extractable private key + base64 public key. */
async function keysFromSeed(seed) {
  const privKey = await x25519PrivKey(seed);
  return { privKey, pubkeyB64: toB64(await x25519(privKey, X25519_BASE_POINT)) };
}

// DEV-532: K_s = X25519(user_sk, spk), the HMAC-SHA256 key of the `auth` eJWT
// for one boot of the device (`spk` is new after every reboot). Imported at once
// as a non-extractable HMAC key and the raw bytes zeroed, so what a session keeps
// opens nothing after the device reboots and does not give `user_sk` back.
async function sessionHmacKey(privKey, spkB64) {
  const ks = await x25519(privKey, fromB64(spkB64));
  try {
    return await crypto.subtle.importKey('raw', ks, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  } finally {
    ks.fill(0);
  }
}

// --- BIP39: the master secret -------------------------------------------------
//
// The master secret of a HEM is 256 bits of entropy from the system CSPRNG.
// Those 32 bytes ARE the master X25519 private key, and the same 32 bytes are
// what the 24 words encode. So the words on a Proof of Personalization are the
// key: any BIP39 implementation decodes them back to the entropy, the checksum
// catches a mistyped word, and nothing else has to be kept.
//
// (The v1 Manager instead ran the words through the BIP39 seed function and
// took a 32-byte window one hex character into the 512-bit result. It loses no
// entropy, but no standard tool reproduces it, and recovery never checked the
// checksum. `authorizeMaster` can still derive that way for a device
// personalised by v1 -- see its `legacy` option.)

const BIP39_ENGLISH = (
  'abandon ability able about above absent absorb abstract absurd abuse access accident account ' +
  'accuse achieve acid acoustic acquire across act action actor actress actual adapt add addict ' +
  'address adjust admit adult advance advice aerobic affair afford afraid again age agent agree ' +
  'ahead aim air airport aisle alarm album alcohol alert alien all alley allow almost alone alpha ' +
  'already also alter always amateur amazing among amount amused analyst anchor ancient anger angle ' +
  'angry animal ankle announce annual another answer antenna antique anxiety any apart apology ' +
  'appear apple approve april arch arctic area arena argue arm armed armor army around arrange ' +
  'arrest arrive arrow art artefact artist artwork ask aspect assault asset assist assume asthma ' +
  'athlete atom attack attend attitude attract auction audit august aunt author auto autumn average ' +
  'avocado avoid awake aware away awesome awful awkward axis baby bachelor bacon badge bag balance ' +
  'balcony ball bamboo banana banner bar barely bargain barrel base basic basket battle beach bean ' +
  'beauty because become beef before begin behave behind believe below belt bench benefit best ' +
  'betray better between beyond bicycle bid bike bind biology bird birth bitter black blade blame ' +
  'blanket blast bleak bless blind blood blossom blouse blue blur blush board boat body boil bomb ' +
  'bone bonus book boost border boring borrow boss bottom bounce box boy bracket brain brand brass ' +
  'brave bread breeze brick bridge brief bright bring brisk broccoli broken bronze broom brother ' +
  'brown brush bubble buddy budget buffalo build bulb bulk bullet bundle bunker burden burger burst ' +
  'bus business busy butter buyer buzz cabbage cabin cable cactus cage cake call calm camera camp ' +
  'can canal cancel candy cannon canoe canvas canyon capable capital captain car carbon card cargo ' +
  'carpet carry cart case cash casino castle casual cat catalog catch category cattle caught cause ' +
  'caution cave ceiling celery cement census century cereal certain chair chalk champion change ' +
  'chaos chapter charge chase chat cheap check cheese chef cherry chest chicken chief child chimney ' +
  'choice choose chronic chuckle chunk churn cigar cinnamon circle citizen city civil claim clap ' +
  'clarify claw clay clean clerk clever click client cliff climb clinic clip clock clog close cloth ' +
  'cloud clown club clump cluster clutch coach coast coconut code coffee coil coin collect color ' +
  'column combine come comfort comic common company concert conduct confirm congress connect ' +
  'consider control convince cook cool copper copy coral core corn correct cost cotton couch ' +
  'country couple course cousin cover coyote crack cradle craft cram crane crash crater crawl crazy ' +
  'cream credit creek crew cricket crime crisp critic crop cross crouch crowd crucial cruel cruise ' +
  'crumble crunch crush cry crystal cube culture cup cupboard curious current curtain curve cushion ' +
  'custom cute cycle dad damage damp dance danger daring dash daughter dawn day deal debate debris ' +
  'decade december decide decline decorate decrease deer defense define defy degree delay deliver ' +
  'demand demise denial dentist deny depart depend deposit depth deputy derive describe desert ' +
  'design desk despair destroy detail detect develop device devote diagram dial diamond diary dice ' +
  'diesel diet differ digital dignity dilemma dinner dinosaur direct dirt disagree discover disease ' +
  'dish dismiss disorder display distance divert divide divorce dizzy doctor document dog doll ' +
  'dolphin domain donate donkey donor door dose double dove draft dragon drama drastic draw dream ' +
  'dress drift drill drink drip drive drop drum dry duck dumb dune during dust dutch duty dwarf ' +
  'dynamic eager eagle early earn earth easily east easy echo ecology economy edge edit educate ' +
  'effort egg eight either elbow elder electric elegant element elephant elevator elite else embark ' +
  'embody embrace emerge emotion employ empower empty enable enact end endless endorse enemy energy ' +
  'enforce engage engine enhance enjoy enlist enough enrich enroll ensure enter entire entry ' +
  'envelope episode equal equip era erase erode erosion error erupt escape essay essence estate ' +
  'eternal ethics evidence evil evoke evolve exact example excess exchange excite exclude excuse ' +
  'execute exercise exhaust exhibit exile exist exit exotic expand expect expire explain expose ' +
  'express extend extra eye eyebrow fabric face faculty fade faint faith fall false fame family ' +
  'famous fan fancy fantasy farm fashion fat fatal father fatigue fault favorite feature february ' +
  'federal fee feed feel female fence festival fetch fever few fiber fiction field figure file film ' +
  'filter final find fine finger finish fire firm first fiscal fish fit fitness fix flag flame ' +
  'flash flat flavor flee flight flip float flock floor flower fluid flush fly foam focus fog foil ' +
  'fold follow food foot force forest forget fork fortune forum forward fossil foster found fox ' +
  'fragile frame frequent fresh friend fringe frog front frost frown frozen fruit fuel fun funny ' +
  'furnace fury future gadget gain galaxy gallery game gap garage garbage garden garlic garment gas ' +
  'gasp gate gather gauge gaze general genius genre gentle genuine gesture ghost giant gift giggle ' +
  'ginger giraffe girl give glad glance glare glass glide glimpse globe gloom glory glove glow glue ' +
  'goat goddess gold good goose gorilla gospel gossip govern gown grab grace grain grant grape ' +
  'grass gravity great green grid grief grit grocery group grow grunt guard guess guide guilt ' +
  'guitar gun gym habit hair half hammer hamster hand happy harbor hard harsh harvest hat have hawk ' +
  'hazard head health heart heavy hedgehog height hello helmet help hen hero hidden high hill hint ' +
  'hip hire history hobby hockey hold hole holiday hollow home honey hood hope horn horror horse ' +
  'hospital host hotel hour hover hub huge human humble humor hundred hungry hunt hurdle hurry hurt ' +
  'husband hybrid ice icon idea identify idle ignore ill illegal illness image imitate immense ' +
  'immune impact impose improve impulse inch include income increase index indicate indoor industry ' +
  'infant inflict inform inhale inherit initial inject injury inmate inner innocent input inquiry ' +
  'insane insect inside inspire install intact interest into invest invite involve iron island ' +
  'isolate issue item ivory jacket jaguar jar jazz jealous jeans jelly jewel job join joke journey ' +
  'joy judge juice jump jungle junior junk just kangaroo keen keep ketchup key kick kid kidney kind ' +
  'kingdom kiss kit kitchen kite kitten kiwi knee knife knock know lab label labor ladder lady lake ' +
  'lamp language laptop large later latin laugh laundry lava law lawn lawsuit layer lazy leader ' +
  'leaf learn leave lecture left leg legal legend leisure lemon lend length lens leopard lesson ' +
  'letter level liar liberty library license life lift light like limb limit link lion liquid list ' +
  'little live lizard load loan lobster local lock logic lonely long loop lottery loud lounge love ' +
  'loyal lucky luggage lumber lunar lunch luxury lyrics machine mad magic magnet maid mail main ' +
  'major make mammal man manage mandate mango mansion manual maple marble march margin marine ' +
  'market marriage mask mass master match material math matrix matter maximum maze meadow mean ' +
  'measure meat mechanic medal media melody melt member memory mention menu mercy merge merit merry ' +
  'mesh message metal method middle midnight milk million mimic mind minimum minor minute miracle ' +
  'mirror misery miss mistake mix mixed mixture mobile model modify mom moment monitor monkey ' +
  'monster month moon moral more morning mosquito mother motion motor mountain mouse move movie ' +
  'much muffin mule multiply muscle museum mushroom music must mutual myself mystery myth naive ' +
  'name napkin narrow nasty nation nature near neck need negative neglect neither nephew nerve nest ' +
  'net network neutral never news next nice night noble noise nominee noodle normal north nose ' +
  'notable note nothing notice novel now nuclear number nurse nut oak obey object oblige obscure ' +
  'observe obtain obvious occur ocean october odor off offer office often oil okay old olive ' +
  'olympic omit once one onion online only open opera opinion oppose option orange orbit orchard ' +
  'order ordinary organ orient original orphan ostrich other outdoor outer output outside oval oven ' +
  'over own owner oxygen oyster ozone pact paddle page pair palace palm panda panel panic panther ' +
  'paper parade parent park parrot party pass patch path patient patrol pattern pause pave payment ' +
  'peace peanut pear peasant pelican pen penalty pencil people pepper perfect permit person pet ' +
  'phone photo phrase physical piano picnic picture piece pig pigeon pill pilot pink pioneer pipe ' +
  'pistol pitch pizza place planet plastic plate play please pledge pluck plug plunge poem poet ' +
  'point polar pole police pond pony pool popular portion position possible post potato pottery ' +
  'poverty powder power practice praise predict prefer prepare present pretty prevent price pride ' +
  'primary print priority prison private prize problem process produce profit program project ' +
  'promote proof property prosper protect proud provide public pudding pull pulp pulse pumpkin ' +
  'punch pupil puppy purchase purity purpose purse push put puzzle pyramid quality quantum quarter ' +
  'question quick quit quiz quote rabbit raccoon race rack radar radio rail rain raise rally ramp ' +
  'ranch random range rapid rare rate rather raven raw razor ready real reason rebel rebuild recall ' +
  'receive recipe record recycle reduce reflect reform refuse region regret regular reject relax ' +
  'release relief rely remain remember remind remove render renew rent reopen repair repeat replace ' +
  'report require rescue resemble resist resource response result retire retreat return reunion ' +
  'reveal review reward rhythm rib ribbon rice rich ride ridge rifle right rigid ring riot ripple ' +
  'risk ritual rival river road roast robot robust rocket romance roof rookie room rose rotate ' +
  'rough round route royal rubber rude rug rule run runway rural sad saddle sadness safe sail salad ' +
  'salmon salon salt salute same sample sand satisfy satoshi sauce sausage save say scale scan ' +
  'scare scatter scene scheme school science scissors scorpion scout scrap screen script scrub sea ' +
  'search season seat second secret section security seed seek segment select sell seminar senior ' +
  'sense sentence series service session settle setup seven shadow shaft shallow share shed shell ' +
  'sheriff shield shift shine ship shiver shock shoe shoot shop short shoulder shove shrimp shrug ' +
  'shuffle shy sibling sick side siege sight sign silent silk silly silver similar simple since ' +
  'sing siren sister situate six size skate sketch ski skill skin skirt skull slab slam sleep ' +
  'slender slice slide slight slim slogan slot slow slush small smart smile smoke smooth snack ' +
  'snake snap sniff snow soap soccer social sock soda soft solar soldier solid solution solve ' +
  'someone song soon sorry sort soul sound soup source south space spare spatial spawn speak ' +
  'special speed spell spend sphere spice spider spike spin spirit split spoil sponsor spoon sport ' +
  'spot spray spread spring spy square squeeze squirrel stable stadium staff stage stairs stamp ' +
  'stand start state stay steak steel stem step stereo stick still sting stock stomach stone stool ' +
  'story stove strategy street strike strong struggle student stuff stumble style subject submit ' +
  'subway success such sudden suffer sugar suggest suit summer sun sunny sunset super supply ' +
  'supreme sure surface surge surprise surround survey suspect sustain swallow swamp swap swarm ' +
  'swear sweet swift swim swing switch sword symbol symptom syrup system table tackle tag tail ' +
  'talent talk tank tape target task taste tattoo taxi teach team tell ten tenant tennis tent term ' +
  'test text thank that theme then theory there they thing this thought three thrive throw thumb ' +
  'thunder ticket tide tiger tilt timber time tiny tip tired tissue title toast tobacco today ' +
  'toddler toe together toilet token tomato tomorrow tone tongue tonight tool tooth top topic ' +
  'topple torch tornado tortoise toss total tourist toward tower town toy track trade traffic ' +
  'tragic train transfer trap trash travel tray treat tree trend trial tribe trick trigger trim ' +
  'trip trophy trouble truck true truly trumpet trust truth try tube tuition tumble tuna tunnel ' +
  'turkey turn turtle twelve twenty twice twin twist two type typical ugly umbrella unable unaware ' +
  'uncle uncover under undo unfair unfold unhappy uniform unique unit universe unknown unlock until ' +
  'unusual unveil update upgrade uphold upon upper upset urban urge usage use used useful useless ' +
  'usual utility vacant vacuum vague valid valley valve van vanish vapor various vast vault vehicle ' +
  'velvet vendor venture venue verb verify version very vessel veteran viable vibrant vicious ' +
  'victory video view village vintage violin virtual virus visa visit visual vital vivid vocal ' +
  'voice void volcano volume vote voyage wage wagon wait walk wall walnut want warfare warm warrior ' +
  'wash wasp waste water wave way wealth weapon wear weasel weather web wedding weekend weird ' +
  'welcome west wet whale what wheat wheel when where whip whisper wide width wife wild will win ' +
  'window wine wing wink winner winter wire wisdom wise wish witness wolf woman wonder wood wool ' +
  'word work world worry worth wrap wreck wrestle wrist write wrong yard year yellow you young ' +
  'youth zebra zero zone zoo'
).split(' ');

const BIP39_INDEX = new Map(BIP39_ENGLISH.map((w, i) => [w, i]));

/**
 * The BIP39 English word list, in order (2048 words): for a page that helps a
 * person type the 24 words - suggesting words as they are typed. Any four
 * leading letters name at most one word. mnemonicToEntropy() still checks
 * the words and their checksum.
 */
const BIP39_WORDS = Object.freeze([...BIP39_ENGLISH]);

/** Normalise as BIP39 requires: NFKD, lower case, single spaces. */
function normaliseMnemonic(mnemonic) {
  return String(mnemonic).normalize('NFKD').toLowerCase().trim().split(/\s+/).join(' ');
}

/**
 * A fresh master secret: `strengthBits` of entropy from the CSPRNG, as words.
 *
 * @param {number} [strengthBits=256]  128-256, a multiple of 32 (256 -> 24 words)
 * @returns {Promise<string>}  The mnemonic. Show it, print it, pass it to initialize().
 */
async function generateMnemonic(strengthBits = 256) {
  if (strengthBits % 32 || strengthBits < 128 || strengthBits > 256) {
    throw new HemError(`Strength must be 128-256 bits and a multiple of 32, got ${strengthBits}`, { code: 'mnemonic_invalid' });
  }
  return entropyToMnemonic(crypto.getRandomValues(new Uint8Array(strengthBits / 8)));
}

/**
 * Entropy -> words. The last word carries a SHA-256 checksum of the entropy.
 *
 * @param {Uint8Array} entropy  16-32 bytes, length a multiple of 4
 * @returns {Promise<string>}
 */
async function entropyToMnemonic(entropy) {
  if (!(entropy instanceof Uint8Array) || entropy.length % 4 || entropy.length < 16 || entropy.length > 32) {
    throw new HemError('Entropy must be 16-32 bytes and a multiple of 4', { code: 'mnemonic_invalid' });
  }
  const checksum = (await sha256(entropy))[0] >> (8 - entropy.length / 4);
  let bits = '';
  for (const b of entropy) bits += b.toString(2).padStart(8, '0');
  bits += checksum.toString(2).padStart(entropy.length / 4, '0');

  const words = [];
  for (let i = 0; i < bits.length / 11; i++) words.push(BIP39_ENGLISH[parseInt(bits.slice(i * 11, i * 11 + 11), 2)]);
  return words.join(' ');
}

/**
 * Words -> entropy, checking the checksum. The error names the word that is not
 * in the list, or says the checksum failed, so a caller can tell a person what
 * to look at rather than "wrong passphrase".
 *
 * @param {string} mnemonic
 * @returns {Promise<Uint8Array>}  The entropy -- for a master secret, the private key itself
 */
async function mnemonicToEntropy(mnemonic) {
  const words = normaliseMnemonic(mnemonic).split(' ').filter(Boolean);
  if (words.length < 12 || words.length > 24 || words.length % 3) {
    throw new HemError(`A mnemonic is 12 to 24 words, in multiples of three; got ${words.length}`, { code: 'mnemonic_invalid', data: { words: words.length } });
  }
  let bits = '';
  for (const [i, w] of words.entries()) {
    const idx = BIP39_INDEX.get(w);
    if (idx === undefined) {
      throw new HemError(`Word ${i + 1} is not a BIP39 word: "${w}"`, { code: 'mnemonic_invalid', data: { word: i + 1, value: w } });
    }
    bits += idx.toString(2).padStart(11, '0');
  }
  const entropyBits = (words.length * 11 * 32) / 33;
  const entropy = new Uint8Array(entropyBits / 8);
  for (let i = 0; i < entropy.length; i++) entropy[i] = parseInt(bits.slice(i * 8, i * 8 + 8), 2);

  const expected = (await sha256(entropy))[0] >> (8 - entropy.length / 4);
  if (parseInt(bits.slice(entropyBits), 2) !== expected) {
    throw new HemError('The mnemonic checksum does not match: a word is wrong or out of order', { code: 'mnemonic_checksum' });
  }
  return entropy;
}

/** Whether the words are a well-formed mnemonic with a matching checksum. */
async function validateMnemonic(mnemonic) {
  try { await mnemonicToEntropy(mnemonic); return true; } catch { return false; }
}

/**
 * The v1 Manager's master-key derivation, for a device personalised by it:
 * the BIP39 seed (PBKDF2-HMAC-SHA512, 2048 rounds, salt "mnemonic"), then the
 * 32 bytes starting one hex character in. Kept only so an existing device can
 * still be opened; never derive a NEW master key this way.
 */
async function legacyMasterSeed(mnemonic) {
  const key = await crypto.subtle.importKey('raw', strToBytes(normaliseMnemonic(mnemonic)), 'PBKDF2', false, ['deriveBits']);
  const seed = new Uint8Array(await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt: strToBytes('mnemonic'), iterations: 2048, hash: 'SHA-512' }, key, 512));
  // The v1 code took seedHex.substr(1, 64): each byte is the low nibble of one
  // seed byte and the high nibble of the next.
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) out[i] = ((seed[i] & 0x0f) << 4) | (seed[i + 1] >> 4);
  return out;
}

// --- Broker (api.encedo.com) --------------------------------------------------
//
// Everything that talks to the Encedo backend lives here, and only here. The
// device does not need it: a HEM behind an air gap authorises with a password,
// manages keys, unlocks storage and reads its log without one broker call.
// The broker is needed for: the clock check-in, mobile push authorisation,
// pairing and listing mobile authenticators, software downloads, `*.ence.do`
// domains with their TLS certificates, device provisioning, and sharing a key
// by e-mail.
//
// One method per endpoint, plus the two polling loops. HEM composes them with
// device calls; a page that needs a broker-only call (a domain check while the
// user types) reaches it through `hem.broker`.

class Broker {
  #url;
  #debug;

  /**
   * @param {string} [url='https://api.encedo.com']  Broker base URL
   * @param {object} [opts]
   * @param {boolean} [opts.debug=false]  Log requests to console
   */
  constructor(url = 'https://api.encedo.com', { debug = false } = {}) {
    this.#url = url.replace(/\/+$/, '');
    this.#debug = debug;
  }

  /** Broker base URL, without a trailing slash. */
  get url() { return this.#url; }

  #req(method, path, body = null, opts = {}) {
    return httpRequest(method, `${this.#url}${path}`, { body, debug: this.#debug, tag: 'Broker', ...opts });
  }

  // -- Check-in ----------------------------------------------------------------

  /** Step 2 of the check-in: the broker counter-signs the device's challenge. */
  checkin(check) {
    return this.#req('POST', '/checkin', check);
  }

  // -- Sessions ----------------------------------------------------------------

  /**
   * Open a broker session.
   *
   * With `eid` (the device id from its config or auth challenge) the session
   * belongs to that device and the reply also says whether it has any paired
   * authenticator: { epk, paired }. Without `eid` the session is an ephemeral
   * key for one remote authorisation: { epk, ... } -- pass the whole object on
   * to /api/auth/ext/request.
   *
   * @param {string|null} [eid]
   * @returns {Promise<{epk: string, paired?: boolean}>}
   */
  session(eid = null) {
    return eid
      ? this.#req('POST', '/notify/session', { eid })
      : this.#req('GET', '/notify/session');
  }

  // -- Remote authorisation events ---------------------------------------------

  /** Publish a device challenge as a push event: { eventid }. */
  eventNew(challenge) {
    return this.#req('POST', '/notify/event/new', challenge);
  }

  /** One poll. Resolves null while the phone has not answered yet (HTTP 202). */
  async eventCheck(eventid, { signal = null } = {}) {
    const r = await this.#req('GET', `/notify/event/check/${eventid}`, null, { signal, withStatus: true });
    return r.status === 202 ? null : r.data;
  }

  /** Withdraw a pending event, so the phone stops showing it. */
  eventDelete(eventid) {
    return this.#req('DELETE', `/notify/event/${eventid}`);
  }

  /**
   * Poll an event until the phone answers, the caller cancels, or `pollTimeout`
   * passes. Resolves with the broker's answer ({ authreply } or { deny }).
   * Rejects with HemError `aborted` or `timeout`; the event is left as it is --
   * HEM.authorizeRemote deletes it.
   */
  waitEvent(eventid, opts = {}) {
    return this.#poll(() => this.eventCheck(eventid, opts), 'Remote auth timed out', opts);
  }

  // -- Pairing a mobile authenticator ------------------------------------------

  /** Start a pairing: { rid, link }. `link` goes into the QR code. */
  registerInit({ epk, eid, request }) {
    return this.#req('POST', '/notify/register/init', { epk, eid, request });
  }

  /** One poll. Resolves null until the QR has been scanned (HTTP 202), then { pid, reply }. */
  async registerCheck(rid, { signal = null } = {}) {
    const r = await this.#req('GET', `/notify/register/check/${rid}`, null, { signal, withStatus: true });
    return r.status === 202 ? null : r.data;
  }

  /** Close a pairing with the device's confirmation of the phone's reply. */
  registerFinalise(rid, confirmation) {
    return this.#req('POST', `/notify/register/finalise/${rid}`, confirmation);
  }

  /** Poll a pairing until the phone has scanned the QR code. */
  waitRegistration(rid, opts = {}) {
    return this.#poll(() => this.registerCheck(rid, opts), 'Ext authenticator registration timed out', opts);
  }

  // -- Paired authenticators ---------------------------------------------------
  //
  // Both take the object HEM.getExtAuthMac returns ({ nonce, mac, eid, epk }):
  // the device proves to the broker that whoever asks holds a system:config
  // token, and the broker answers for that device only.

  /** Authenticators paired with the device: [{ pid, ... }]. */
  subscribersList(mac) {
    return this.#req('POST', '/notify/subscribers/list', mac);
  }

  /** Remove one paired authenticator; `mac.pid` names it. */
  subscribersDelete(mac) {
    return this.#req('POST', '/notify/subscribers/delete', mac);
  }

  /**
   * Send one paired authenticator a test push carrying `mac.code` (eight digits),
   * which the app shows. `mac.pid` names the phone. Resolves { sent: true } once
   * FCM took it; throws http_409 when FCM no longer knows the phone (pair again),
   * http_429 for a second test within a minute, http_502 when FCM failed.
   */
  subscribersTest(mac) {
    return this.#req('POST', '/notify/subscribers/test', mac);
  }

  // -- Software downloads ------------------------------------------------------

  /**
   * Download a firmware or UI image announced by the check-in.
   *
   * @param {'firmware'|'dashboard'} kind
   * @param {string} version   `newfws` / `newuis` from HEM.hemCheckin(), verbatim
   * @returns {Promise<Uint8Array>}  Image bytes, ready for HEM.uploadFirmware / uploadUi
   */
  download(kind, version, { signal = null, timeoutMs = 0 } = {}) {
    const v = version.replace(/\//g, '_').replace(/\+/g, '-').replace(/=+$/, '');
    const path = kind === 'firmware' ? `/download/firmware/${v}/bin` : `/download/dashboard/${v}`;
    return this.#req('GET', path, null, { bytes: true, signal, timeoutMs });
  }

  // -- *.ence.do domains and TLS -----------------------------------------------

  /** Prefixes the broker offers for `<prefix>.ence.do` hostnames: { prefix: [...] }. */
  /**
   * FW 1.4 (DEV-530): the broker's approval of a firmware install. `challenge`
   * is what check_fw answered (HEM.checkFirmware), sent unchanged; the answer
   * `{ iss, response }` goes to HEM.installFirmware(token, { approval }). One
   * answer, 60 s from the check.
   *
   * @param {object} challenge  `{ fws, newfws, epk, nonce, mac, genuine?, sig? }`
   * @returns {Promise<{iss: string, response: string}>}
   * @throws {HemError} `fw_device` (400 `{e: 'device'}`: genuine / sig missing or
   *   wrong, or the broker does not know the device), `fw_not_allowed` (403: the
   *   release is not allowed for this device), `fw_unknown` (404: an unknown
   *   release - or a broker without this endpoint)
   */
  async firmwareValidate(challenge) {
    try {
      return await this.#req('POST', '/firmware/validate', challenge);
    } catch (e) {
      if (!(e instanceof HemError)) throw e;
      const said = e.status === 400 && e.data?.e === 'device' ? ['fw_device', 'The broker does not recognise this module']
        : e.status === 403 ? ['fw_not_allowed', 'This release is not allowed for this module']
        : e.status === 404 ? ['fw_unknown', 'The broker does not know this release'] : null;
      if (!said) throw e;
      throw new HemError(said[1], { code: said[0], status: e.status, data: e.data });
    }
  }

  domainPredefs() {
    return this.#req('GET', '/domain/predefs');
  }

  /**
   * Whether `<prefix>.ence.do` is already registered.
   *
   * The broker answers 200 for a registered name and 404 for a free one; any
   * other failure is thrown, because "unreachable" must not read as "free".
   *
   * @returns {Promise<boolean>}  true when taken
   */
  async domainTaken(prefix) {
    try {
      await this.#req('GET', `/domain/check/${encodeURIComponent(prefix)}`);
      return true;
    } catch (e) {
      if (e instanceof HemError && e.status === 404) return false;
      throw e;
    }
  }

  /**
   * Register (or re-register) `<prefix>.ence.do` for a device and obtain its
   * TLS material: { emp, key, crt }, which goes to the device as
   * setConfig(token, { tls }). `genuine` is the device attestation; `csr` and
   * `ip` are given when a new certificate is requested. An EPA has no address
   * of its own on a USB network: its name is a CNAME to the technical name it
   * answers at (`<id>.cloud.ence.do`), sent as `cname` instead of `ip`.
   */
  domainRegister(prefix, { genuine, csr = null, ip = null, cname = null }) {
    const body = { genuine };
    if (csr) body.csr = csr;
    if (ip) body.ip = ip;
    if (cname) body.cname = cname;
    return this.#req('POST', `/domain/register/${encodeURIComponent(prefix)}`, body);
  }

  /**
   * Where a registration that did not finish at once has got to. A prefix of
   * the owner's choosing is confirmed by e-mail first, so domainRegister()
   * answers 201 with an { id } instead of the tls block; this reads
   * { status: 'pending' | 'email_confirmed' | 'done' | 'failed', ... } for it,
   * and once `status` is 'done' the answer is the tls block itself.
   */
  domainStatus(id) {
    return this.#req('GET', `/domain/register/${encodeURIComponent(id)}`);
  }

  /**
   * Poll a pending registration until it is done. `onPending` gets the status
   * each time, so a page can say "check your inbox" and then "confirmed".
   * Rejects with HemError `domain_failed` when the broker gives up, `timeout`
   * when the caller does (a minute per poll of 4 s by default: four minutes).
   */
  async waitDomain(id, { pollInterval = 4_000, pollTimeout = 240_000, onPending = null, signal = null } = {}) {
    return this.#poll(async () => {
      const answer = await this.domainStatus(id);
      if (answer?.status === 'failed') throw new HemError('The domain registration failed', { code: 'domain_failed' });
      if (answer?.status === 'done' || answer?.crt) return answer;
      if (onPending) onPending(answer?.status ?? 'pending');
      return null;
    }, 'The domain registration was not confirmed in time', { pollInterval, pollTimeout, signal });
  }

  // -- Provisioning ------------------------------------------------------------

  /**
   * Turn a device's CSR into its certificate. Takes the { csr, key, genuine }
   * fields of HEM.getAttestation() on an unprovisioned device; the result is
   * installed with HEM.installProvisioning().
   *
   * In practice: a factory step (PPA production), see HEM.installProvisioning().
   */
  provisioning({ csr, key, genuine }) {
    return this.#req('POST', '/provisioning', { csr, key, genuine });
  }

  // -- Sharing -----------------------------------------------------------------

  /**
   * E-mail a share code (the object HEM's key-share page builds) to someone.
   *
   * @param {string} email
   * @param {object} shareCode   Sent as base64(JSON)
   * @param {string} [auth='']
   */
  shareEmailPubkey(email, shareCode, auth = '') {
    return this.#req('POST', '/share/emailpubkey', {
      email,
      msg: toB64(strToBytes(JSON.stringify(shareCode))),
      auth,
    });
  }

  // -- Polling -----------------------------------------------------------------

  async #poll(step, timeoutMessage, { pollInterval = 2_000, pollTimeout = 60_000, onPending = null, signal = null } = {}) {
    const deadline = Date.now() + pollTimeout;
    while (Date.now() < deadline) {
      await sleep(pollInterval, signal);
      if (onPending) onPending();
      const result = await step();
      if (result !== null) return result;
    }
    throw new HemError(timeoutMessage, { code: 'timeout' });
  }
}

// --- Audit log verification ---------------------------------------------------

const LOG_KEY_ROTATE = '32';      // LOGGER_KEY_ROTATE: data = the next per-file public key
const LOG_EVENTS_LOST = '33';     // LOGGER_EVENTS_LOST: data = u32 LE count of dropped events

/**
 * Verify an audit-log file (format v2, firmware 1.3+) against the device log key.
 *
 * One line per event, seven `|`-separated fields:
 * `seq|ts|type|result|subject|data|sig`. `seq` is hex and runs from 0 by one;
 * `data` and `sig` are base64url. Every line is signed (Ed25519, `sig`, over
 * the text up to and including the last `|`) with a per-file key. That key is
 * announced by a header line - type 0, result 0, subject `v2`, data = the
 * per-file public key (32 B) followed by the device log key's signature over
 * it (64 B) - and replaced at a UTC day change by a LOGGER_KEY_ROTATE line
 * naming the next key, followed by the next header. Lines starting with `#`
 * are comments.
 *
 * A gap in `seq` is a deleted line: provable, because nobody else can sign the
 * missing number, so the rest of the file still verifies and the gap is
 * reported. Lines missing at the very end cannot be detected - the device
 * stops by power-off and there is no end marker.
 *
 * Pure Web Crypto, no device call: pass what getLoggerKey() and getLogFile()
 * returned. Requires Ed25519 in Web Crypto (Chrome 137+ / Firefox 130+ / Node 18+).
 *
 * @param {string|Uint8Array} deviceKey  `key` from HEM.getLoggerKey() (base64), or its 32 bytes
 * @param {string} logText               The log file
 * @returns {Promise<{ok: boolean, lines: number, headers: number, rotations: number, lost: number,
 *           gaps: Array<{after: number, next: number}>, line?: number, reason?: string}>}
 *          `ok` is true when every line verifies and `seq` has no gap. `line`
 *          (1-based line of the file) and `reason` name the first failure:
 *          'format', 'cut_front', 'no_header', 'header', 'rotate', 'signature'.
 */
/**
 * The data of a signature entry in the audit log, firmware 1.4 (DEV-551):
 * exdsa/sign (type 0x20) and pqc/mldsa/sign (0x29), OK and FAILED. The KID,
 * the digest of the message (SHA-256 of msg; for alg ECDSA and ML-DSA-mu the
 * value as sent) and the ctx of the token - an object as JSON with its keys in
 * order. Bytes after the ctx are ignored: later firmware may add fields. A 1.3
 * entry (the KID alone) gives digest and ctx null.
 *
 * @param {Uint8Array|string} data  The entry's data field: bytes, or base64 / base64url as in the log line
 * @returns {{kid: string, version: number|null, digest: Uint8Array|null, ctx: string|object|null}|null}
 *   null when it is shorter than a KID
 */
function parseSignLogEntry(data) {
  const b = typeof data === 'string' ? fromB64(data) : data;
  if (!(b instanceof Uint8Array) || b.length < 16) return null;
  const kid = toHex(b.subarray(0, 16));
  if (b.length < 18 || b[16] !== 1) return { kid, version: b.length > 16 ? b[16] : null, digest: null, ctx: null };
  const d = b[17];
  const digest = d && b.length >= 18 + d ? b.slice(18, 18 + d) : null;
  let ctx = null;
  const at = 18 + d;
  if (b.length > at) {
    const c = b[at];
    if (c && b.length >= at + 1 + c) {
      const text = new TextDecoder().decode(b.subarray(at + 1, at + 1 + c));
      try { ctx = text.startsWith('{') ? JSON.parse(text) : text; } catch { ctx = text; }
    }
  }
  return { kid, version: 1, digest, ctx };
}

async function verifyLog(deviceKey, logText) {
  const report = { ok: false, lines: 0, headers: 0, rotations: 0, lost: 0, gaps: [] };
  const fail = (line, reason) => ({ ...report, line, reason });
  const ed25519 = (raw) => crypto.subtle.importKey('raw', raw, { name: 'Ed25519' }, false, ['verify']);
  const devKey = await ed25519(deviceKey instanceof Uint8Array ? deviceKey : fromB64(deviceKey));

  let fileKey = null;       // the per-file key of the last header
  let rotated = null;       // the key a LOGGER_KEY_ROTATE line announced
  let prevSeq = null;
  const rows = logText.split('\n');
  for (let i = 0; i < rows.length; i++) {
    const line = rows[i].replace(/\r$/, '');
    if (!line || line[0] === '#') continue;
    const f = line.split('|');
    if (f.length !== 7) return fail(i + 1, 'format');

    const seq = parseInt(f[0], 16);
    if (prevSeq === null && seq !== 0) return fail(i + 1, 'cut_front');
    if (prevSeq !== null && seq !== prevSeq + 1) report.gaps.push({ after: prevSeq, next: seq });
    prevSeq = seq;

    if (f[2] === '0' && f[3] === '0' && f[4] === 'v2') {
      const cert = fromB64(f[5]);
      if (cert.length !== 96) return fail(i + 1, 'header');
      const pub = cert.subarray(0, 32);
      if (!await crypto.subtle.verify({ name: 'Ed25519' }, devKey, cert.subarray(32), pub)) return fail(i + 1, 'header');
      if (report.headers > 0 && !(rotated && bytesEqual(rotated, pub))) return fail(i + 1, 'rotate');
      fileKey = await ed25519(pub);
      rotated = null;
      report.headers++;
    }
    if (!fileKey) return fail(i + 1, 'no_header');

    const sig = fromB64(f[6]);
    const text = strToBytes(line.slice(0, line.lastIndexOf('|') + 1));
    if (sig.length !== 64 || !await crypto.subtle.verify({ name: 'Ed25519' }, fileKey, sig, text)) return fail(i + 1, 'signature');

    if (f[2] === LOG_KEY_ROTATE) { rotated = fromB64(f[5]); report.rotations++; }
    if (f[2] === LOG_EVENTS_LOST) {
      const d = fromB64(f[5]);
      if (d.length >= 4) report.lost += (d[0] | d[1] << 8 | d[2] << 16 | d[3] << 24) >>> 0;
    }
    report.lines++;
  }
  if (!report.lines) return fail(0, 'no_header');
  return { ...report, ok: report.gaps.length === 0 };
}

/**
 * Check that the device still holds the private half of the logger key it just
 * handed over: `/api/logger/key` answers with the public key, a fresh nonce and
 * an Ed25519 signature over the label `encedo-logger-key:v1:` followed by that
 * nonce (firmware DEV-519; the label keeps this proof apart from the log header
 * certificate, which the same key signs over 32 raw bytes). A signature over
 * the nonce alone - what firmware before DEV-519 sent - is a false.
 * Verifying a log file against a key nobody has
 * proved possession of shows only that the file is self-consistent, so do this
 * first and treat a false as "this device did not sign anything".
 *
 * @param {{key: string, nonce: string, nonce_signed: string}} loggerKey  getLoggerKey()'s answer
 * @param {Uint8Array} [expectedNonce]  The nonce passed to getLoggerKey(); the
 *   device must have signed exactly that, or the answer may be a replay
 * @returns {Promise<boolean>}
 */
const LOGGER_KEY_PROOF_LABEL = 'encedo-logger-key:v1:';   // GET /api/logger/key: nonce_signed is over this label + nonce (DEV-519)

async function verifyLoggerKey(loggerKey, expectedNonce = null) {
  const { key, nonce, nonce_signed: signature } = loggerKey ?? {};
  if (!key || !nonce || !signature) return false;
  if (expectedNonce && !bytesEqual(fromB64(nonce), expectedNonce)) return false;
  try {
    const pubKey = await crypto.subtle.importKey('raw', fromB64(key), { name: 'Ed25519' }, false, ['verify']);
    const label = strToBytes(LOGGER_KEY_PROOF_LABEL);
    const nonceBytes = fromB64(nonce);
    const signed = new Uint8Array(label.length + nonceBytes.length);   // label || nonce
    signed.set(label);
    signed.set(nonceBytes, label.length);
    return await crypto.subtle.verify({ name: 'Ed25519' }, pubKey, fromB64(signature), signed);
  } catch {
    return false;      // a key that will not even import has not signed anything
  }
}

// --- /api/crypto/* shared options ---------------------------------------------

/**
 * Device limits the SDK checks before a request goes out. Exceeding one
 * surfaces from the device as an opaque HTTP 400, so the SDK checks them where
 * the caller can still see which argument was at fault. Each value comes from
 * `encedo_firmware/docs/HEM_API_reference_1.3.x.md`; the section is named next
 * to it, so a firmware change is one line here.
 */
const LIMITS = Object.freeze({
  cryptoMsg: 2048,                // "Common rules (HMAC, ExDSA, cipher endpoints)": msg
  hkdfField: 128,                 // POST /api/crypto/ecdh: hkdf_salt / hkdf_ctx, 1..128 B
  hkdfLenMin: 16,                 // POST /api/crypto/ecdh: hkdf_len 16..128
  hkdfLenMax: 128,
  hkdfItems: 8,                   // POST /api/crypto/ecdh: hkdf_args, 1..8 items
  hkdfReserved: 'encedo-',        // POST /api/crypto/ecdh: an hkdf_ctx starting with it -> 400
  pageSize: 15,                   // POST /api/keymgmt/search, GET list: at most 15 a page
  cryptoCt: 2064,                 // cipher/decrypt, cipher/unwrap, hpke/open: msg / ct decoded at most 2064 B
  aad: 256,                       // cipher/encrypt, cipher/decrypt, hpke/seal, hpke/open: aad 1..256 B
  sigCtx: 255,                    // exdsa/sign, exdsa/verify, pqc/mldsa/sign, pqc/mldsa/verify: ctx 1..255 B
  tokenCtx: 64,                   // auth/token (auth claim), auth/ext/request: ctx 1..64 B of UTF-8 (the firmware counts strlen)
  tokenCtx14: 255,                // FW 1.4 (DEV-554): ctx 1..255 B, a text or the object as JSON without spaces
  remoteNote: 128,                // auth/ext/request: note 1..128 B of UTF-8
  certDer: 2048,                  // POST /api/system/config (bootstrap): att.crt, at most 2048 B decoded
});
const HKDF_RESERVED = strToBytes(LIMITS.hkdfReserved);

// Firmware 1.4 algorithms (DEV-487 / 492 / 497)
const MAC_ALGS = ['AES128-CMAC', 'AES192-CMAC', 'AES256-CMAC', 'AES128-GMAC', 'AES192-GMAC', 'AES256-GMAC'];
const KMAC_ALGS = ['KMAC128', 'KMAC256'];
const KWP_ALGS = ['AES128-KWP', 'AES192-KWP', 'AES256-KWP'];
/** What an attestation may be limited to (FW 1.4, DEV-542): the blocks of the token. */
const ATTEST_SCOPES = ['key', 'assurance', 'device', 'auth', 'metadata', 'host'];

/** `scope` of an attestation request: 1..8 of ATTEST_SCOPES, each once; key and metadata need a kid, assurance is not with device. */
function checkAttestScope(op, scope, kid) {
  if (scope === null || scope === undefined) return null;
  const bad = (what) => new HemError(`${op}: ${what}`, { code: 'invalid_arg' });
  if (!Array.isArray(scope) || scope.length < 1 || scope.length > 8 || new Set(scope).size !== scope.length || !scope.every((x) => ATTEST_SCOPES.includes(x))) {
    throw bad(`scope is 1..8 of ${ATTEST_SCOPES.join(', ')}, each once`);
  }
  if (!kid && (scope.includes('key') || scope.includes('metadata'))) throw bad('scope key and metadata need a kid');
  if (scope.includes('assurance') && scope.includes('device')) throw bad('scope assurance is the device block with the assurance alone: not together with device');
  return [...scope];
}

/** The attest block of a create / derive request (FW 1.4, DEV-536): what attest() sends, for the key being made. */
function attestBlock(op, req) {
  if (!req) return null;
  const { nonce, aud, scope = null, includeMetadata = false, popArgs = null } = req;
  if (!(nonce instanceof Uint8Array) || nonce.length < 32 || nonce.length > 64) throw new HemError(`${op}: attest.nonce is 32..64 bytes`, { code: 'invalid_arg' });
  if (typeof aud !== 'string' || !aud) throw new HemError(`${op}: attest.aud is the verifier, 1..64 printable ASCII`, { code: 'invalid_arg' });
  const block = { nonce: toB64(nonce), aud };
  const sc = checkAttestScope(op, scope, true);
  if (sc) block.scope = sc;
  if (includeMetadata) block.include_metadata = true;
  if (popArgs) block.pop_args = popArgsBody(popArgs);
  return block;
}

/** pop_args of an attestation: {} = signature; { verifierEphPub } = ECDH-MAC; { ciphertext } = KEM-MAC; { enc } = HPKE export. */
function popArgsBody(popArgs) {
  const pop = {};
  if (popArgs.verifierEphPub) pop.verifier_eph_pub = toB64(popArgs.verifierEphPub);
  if (popArgs.ciphertext) pop.ciphertext = toB64(popArgs.ciphertext);
  if (popArgs.enc) pop.enc = toB64(popArgs.enc);
  return pop;
}

const KID_RE = /^[0-9a-fA-F]{32}$/;

/**
 * The options object of a method whose required arguments are `n` positional
 * ones. Anything else in that place - a number, a string, bytes, or one more
 * argument after it - is a call written for the older positional signature
 * (MIGRATION.md): destructuring it would quietly run with defaults the caller
 * never chose (`authorizePassword(pw, scope, 900)` would get 300 s), so throw.
 */
function optsArg(op, args, n) {
  const opts = args[n];
  const bad = args.length > n + 1
    || (opts !== undefined && opts !== null
      && (typeof opts !== 'object' || Array.isArray(opts) || ArrayBuffer.isView(opts)));
  if (bad) {
    throw new HemError(`${op}: takes ${n} arguments and an options object - an older positional call? See MIGRATION.md`,
      { code: 'invalid_arg' });
  }
  return opts ?? {};
}

/**
 * Write the ext_kid / pubkey selector into a request body.
 *
 * Both name a peer public key and turn the operation into an indirect one: the
 * device runs ECDH between `kid` and the peer key and uses the shared secret as
 * the operation's key, so the key actually in use never exists outside the HEM.
 * Naming the key's *own* public key is legal and yields a self-ECDH key — the
 * construction the config-free WireGuard client uses to authenticate its
 * configuration. The peer key must be of the same type as `kid`.
 *
 * `required`: the operation has no meaning without a peer (ecdh), so neither
 * field is an error here rather than a 400 from the device.
 */
function applyPeerKey(body, opts, op, { required = false } = {}) {
  const { extKid = null, pubkey = null } = opts;
  if (extKid && pubkey) {
    throw new HemError(`${op}: pass extKid or pubkey, not both`, { code: 'invalid_arg' });
  }
  if (required && !extKid && !pubkey) {
    throw new HemError(`${op}: needs the peer, as extKid or pubkey`, { code: 'invalid_arg' });
  }
  if (pubkey && !(pubkey instanceof Uint8Array)) {
    throw new HemError(`${op}: pubkey must be a Uint8Array (raw key bytes)`, { code: 'invalid_arg' });
  }
  if (extKid && !(typeof extKid === 'string' && KID_RE.test(extKid))) {
    throw new HemError(`${op}: extKid is a KID, 32 hex characters`, { code: 'invalid_arg' });
  }
  if (extKid) body.ext_kid = extKid;
  else if (pubkey) body.pubkey = toB64(pubkey);
}

/** `hkdf_len`: an integer in the device's range (a fraction is a 400 since DEV-502). */
function checkHkdfLen(op, len) {
  if (!Number.isInteger(len) || len < LIMITS.hkdfLenMin || len > LIMITS.hkdfLenMax) {
    throw new HemError(`${op}: hkdfLen is an integer ${LIMITS.hkdfLenMin}..${LIMITS.hkdfLenMax}, got ${len}`,
      { code: 'invalid_arg' });
  }
}

/**
 * Write the optional HKDF salt and context (`hkdf_salt`, `hkdf_ctx`). With a
 * peer key the device derives the operation key by HKDF over the ECDH secret;
 * the context domain-separates that key and the salt varies it, and both must
 * be repeated verbatim to get the same key back. Each is 1..128 bytes; a
 * context starting with `encedo-` is reserved for the device's own labels.
 * Ignored by the device without a peer key.
 */
function applyHkdf(body, opts, op) {
  for (const [name, field] of [['hkdfSalt', 'hkdf_salt'], ['hkdfCtx', 'hkdf_ctx']]) {
    const v = opts[name];
    if (v === null || v === undefined) continue;
    const bytes = v instanceof Uint8Array ? v : strToBytes(v);
    if (bytes.length < 1 || bytes.length > LIMITS.hkdfField) {
      throw new HemError(`${op}: ${name} is ${bytes.length} bytes, must be 1..${LIMITS.hkdfField}`, { code: 'invalid_arg' });
    }
    if (field === 'hkdf_ctx' && bytesEqual(bytes.subarray(0, HKDF_RESERVED.length), HKDF_RESERVED)) {
      throw new HemError(`${op}: hkdfCtx may not start with "${LIMITS.hkdfReserved}" (reserved by the device)`, { code: 'invalid_arg' });
    }
    body[field] = toB64(bytes);
  }
}

/** The body of crypto/mac (FW 1.4): kid, alg, msg, a peer and its HKDF fields. */
function macBody(op, kid, data, alg, opts) {
  if (!MAC_ALGS.includes(alg)) throw new HemError(`${op}: alg is one of ${MAC_ALGS.join(', ')}`, { code: 'invalid_arg' });
  const bytes = checkLen(op, 'data', asBytes(data), LIMITS.cryptoMsg);
  const body = { kid, alg, msg: toB64(bytes) };
  applyPeerKey(body, opts, op);
  applyHkdf(body, opts, op);
  return body;
}

/** FW 1.4: customization / len of a KMAC request; refused with any other alg. Returns whether it is KMAC. */
function applyKmac(op, body, alg, { customization = null, len = null }) {
  const kmac = KMAC_ALGS.includes(alg);
  if (!kmac && (customization !== null || len !== null)) throw new HemError(`${op}: customization and len are for KMAC128 / KMAC256`, { code: 'invalid_arg' });
  if (customization !== null) body.customization = toB64(checkLen(op, 'customization', asBytes(customization), LIMITS.hkdfField));
  if (len !== null) {
    if (!(Number.isInteger(len) && len >= 16 && len <= 64)) throw new HemError(`${op}: len is 16..64 bytes`, { code: 'invalid_arg' });
    body.len = len;
  }
  return kmac;
}

/** Bytes as given, or a string as UTF-8. */
function asBytes(v) {
  return v instanceof Uint8Array ? v : strToBytes(String(v));
}

/** A scope as a list: a string is one value, an array 1..8 of them. */
function scopeList(scope) {
  return Array.isArray(scope) ? scope : [scope];
}

/**
 * Whether a granted value is within an asked one: the same value, or the same
 * drive with less access - `storage:diskN` / `:ro` within `:rw` (the phone
 * turned writing off). Anything else is wider.
 */
function scopeCovers(asked, granted) {
  if (asked === granted) return true;
  const drive = (s) => /^storage:disk([01])(?::(ro|rw))?$/.exec(s);
  const a = drive(asked), g = drive(granted);
  return !!(a && g && a[1] === g[1] && (a[2] === 'rw' || (g[2] ?? 'ro') === (a[2] ?? 'ro')));
}

/** The device answers a bad scope with a bare 400; catch the shape here. */
function checkScope(scope) {
  const list = scopeList(scope);
  const ok = list.length >= 1 && list.length <= 8 && list.every(s => typeof s === 'string' && s.length > 0 && s.length <= 44)
    && new Set(list).size === list.length && list.filter(s => s.startsWith('storage:')).length <= 1;
  if (!ok) throw new HemError('A scope is a string, or 1..8 distinct strings with at most one storage:*', { code: 'invalid_arg' });
}

const b64OrNull = (v) => (typeof v === 'string' && v ? fromB64(v) : null);

/**
 * @typedef {object} KeyEntry
 * @property {string} kid            32 hex characters
 * @property {string} label
 * @property {string} type           The key type, e.g. 'SECP256R1', 'AES256', 'GENERIC_DER'
 * @property {string[]} flags        Device flags ('ECDH_RAW' follows 'ECDH' on a key of that mode): 'ATT' (made inside the HEM), 'PKEY'
 *                                   (private half stored), 'ECDH', 'ExDSA', 'CERT', 'PQC', 'HPKE'
 * @property {Uint8Array|null} description
 * @property {number|null} created   Unix seconds
 * @property {number|null} updated
 * @property {Uint8Array|null} pubkey  When the call asked for it (or getKeyPublicInfo)
 * @property {Uint8Array|null} der     Certificate records, getKeyPublicInfo only
 * @property {boolean} enabled       FW 1.4: false for a disabled key (updateKey enabled); true on 1.3
 * @property {number|null} nbf       FW 1.4: usable from (unix seconds), when set
 * @property {number|null} exp       FW 1.4: usable until - after it only decryption and verification
 * @property {{approvers: string[]}|null} policy  FW 1.4: signs only with the approval of one of these apps
 *   (create and get answer it; flags then hold 'APPROVAL', 'POL' and 'DESCR_RO')
 * @property {string|null} attestation  FW 1.4: the attestation JWT of a key made with `attest` (create, derive)
 * @property {string|null} attestationError  FW 1.4: the key is stored but its attestation could not be made
 */

/**
 * One key as the SDK hands it out, from a list, search, get, create or derive
 * answer. The device's `type` is the flags and the type joined by commas
 * ('ATT,PKEY,ECDH,ExDSA,SECP256R1'); it is split here so no caller has to.
 */
function keyEntry(e) {
  const parts = String(e.type ?? '').split(',').filter(Boolean);
  return {
    kid: e.kid ?? '',
    label: e.label ?? '',
    type: parts.at(-1) ?? '',
    flags: parts.slice(0, -1),
    description: b64OrNull(e.descr),
    created: e.created ?? null,
    updated: e.updated ?? null,
    pubkey: b64OrNull(e.pubkey),
    der: b64OrNull(e.der),
    enabled: e.enabled !== false,
    nbf: e.nbf ?? null,
    exp: e.exp ?? null,
    policy: Array.isArray(e.policy?.approvers) ? { approvers: [...e.policy.approvers] } : null,
    attestation: typeof e.attestation === 'string' ? e.attestation : null,   // FW 1.4: create / derive with attest
    attestationError: e.attestation === undefined && typeof e.error === 'string' ? e.error : null,   // stored, but no token made
  };
}

/** A list or search page; `listed` drives the paging (see listKeys). */
function keyPage(data, offset) {
  const list = (data.list ?? []).map(keyEntry);
  return {
    list,
    offset: data.offset ?? offset,
    total: data.total ?? list.length,
    listed: data.listed ?? list.length,
    deleted: data.deleted ?? 0,
    invalid: data.invalid ?? 0,
  };
}

/** kdf / aead / info / aad of an HPKE request, the same for seal and open. */
function applyHpkeSuite(body, { kdf, aead, info, aad }) {
  if (kdf) body.kdf = kdf;
  if (aead) body.aead = aead;
  if (info !== null && info !== undefined) body.info = toB64(asBytes(info));
  if (aad) body.aad = toB64(checkLen('hpke', 'aad', asBytes(aad), LIMITS.aad));
}

/** The request body of hmac/otp: TOTP takes period / time, HOTP a counter. */
function otpBody(kid, { mode = 'TOTP', digits = null, period = null, time = null, counter = null } = {}) {
  const body = { kid, mode };
  if (digits !== null) body.digits = digits;
  if (mode === 'TOTP') {
    if (counter !== null) throw new HemError('otp: a counter is for HOTP', { code: 'invalid_arg' });
    if (period !== null) body.period = period;
    if (time !== null) body.time = time;
  } else if (mode === 'HOTP') {
    if (period !== null || time !== null) throw new HemError('otp: period and time are for TOTP', { code: 'invalid_arg' });
    if (counter === null) throw new HemError('otp: HOTP needs a counter', { code: 'invalid_arg' });
    body.counter = counter;
  } else {
    throw new HemError(`otp: mode is TOTP or HOTP, not ${mode}`, { code: 'invalid_arg' });
  }
  return body;
}

function checkMsgSize(op, data) {
  if (data.length > LIMITS.cryptoMsg) {
    throw new HemError(`${op}: message is ${data.length} bytes, max ${LIMITS.cryptoMsg}`,
      { code: 'invalid_arg' });
  }
}

/**
 * A byte field of `min..max` bytes, as bytes: the device answers a field out
 * of range with a bare 400 (an empty one too), so say which field it was.
 */
function checkLen(op, name, bytes, max, min = 1) {
  if (bytes.length < min || bytes.length > max) {
    throw new HemError(`${op}: ${name} is ${bytes.length} bytes, must be ${min}..${max}`, { code: 'invalid_arg' });
  }
  return bytes;
}

const CTX_KEYS = ['h', 'l', 't', 'u', 'uv'];

/**
 * The `ctx` of a token request (auth/token, auth/ext/request), checked whole
 * before any request: the device answers a wrong one with a bare 400 (FW 1.4)
 * or drops it without a word (1.3) - while the SDK would cache the token under
 * the value the caller passed.
 *
 * - Text: 1..64 bytes of UTF-8 on firmware 1.3, 1..255 on 1.4 (DEV-554). The
 *   firmware counts bytes, not characters: 'ż' is 2. A text starting with '{'
 *   or '!' is reserved (DEV-549).
 * - Object (FW 1.4, DEV-540 / DEV-559), a limit the device never ignores:
 *   `h` base64 SHA-256 of the one message the token may sign (messageHash()),
 *   `l` a label, `u` 1..65535 uses; for the phone login also `t` (60..43200 s,
 *   the longest lifetime) and `uv` ('bio' | 'pin'). At most 255 bytes as JSON.
 *
 * @returns {null | {value: string|object, key: string, v14: boolean, limited: boolean}}
 *   `value` goes into the request (an object with its keys sorted), `key` is the
 *   same as one string for the token cache, `v14` says it needs firmware 1.4, and
 *   `limited` marks a token with `u` or `h` - used up or bound to one message, it
 *   is never cached.
 */
function tokenCtx(op, ctx, { remote = false } = {}) {
  if (ctx === null || ctx === undefined) return null;
  const bad = (what) => new HemError(`${op}: ${what}`, { code: 'invalid_arg' });
  if (typeof ctx === 'string') {
    if (!inUtf8Len(ctx, 1, LIMITS.tokenCtx14)) throw bad(`ctx is 1..${LIMITS.tokenCtx14} bytes of UTF-8 (${LIMITS.tokenCtx} before firmware 1.4)`);
    if (ctx[0] === '{' || ctx[0] === '!') throw bad(`a text ctx may not start with '{' or '!': the firmware keeps them for itself`);
    return { value: ctx, key: ctx, v14: !inUtf8Len(ctx, 1, LIMITS.tokenCtx), limited: false };
  }
  if (typeof ctx !== 'object' || Array.isArray(ctx)) throw bad('ctx is a text or an object');
  const keys = Object.keys(ctx).sort();
  if (!keys.length) throw bad('a ctx object has at least one key');
  const unknown = keys.filter((k) => !CTX_KEYS.includes(k));
  if (unknown.length) throw bad(`ctx takes ${CTX_KEYS.join(', ')}, not ${unknown.join(', ')}`);
  const { h, l, t, u, uv } = ctx;
  if (h !== undefined) {
    let raw = null;
    try { raw = typeof h === 'string' ? fromB64(h) : null; } catch { /* not base64 */ }
    if (!raw || raw.length !== 32 || toB64(raw) !== h) throw bad('ctx.h is the base64 of a SHA-256, 32 bytes: messageHash() makes it');
  }
  if (l !== undefined && (typeof l !== 'string' || !l)) throw bad('ctx.l is a label, a text that is not empty');
  if (u !== undefined && !(Number.isInteger(u) && u >= 1 && u <= 65535)) throw bad('ctx.u is a whole number of uses, 1..65535');
  if (t !== undefined) {
    if (!remote) throw bad('ctx.t is for the phone login (authorizeRemote); here the lifetime is expSeconds');
    if (!(Number.isInteger(t) && t >= 60 && t <= 43_200)) throw bad('ctx.t is a whole number of seconds, 60..43200');
  }
  if (uv !== undefined) {
    if (!remote) throw bad('ctx.uv is for the phone login (authorizeRemote)');
    if (uv !== 'bio' && uv !== 'pin') throw bad(`ctx.uv is 'bio' or 'pin'`);
  }
  const value = Object.fromEntries(keys.map((k) => [k, ctx[k]]));
  const key = JSON.stringify(value);
  if (!inUtf8Len(key, 1, LIMITS.tokenCtx14)) throw bad(`ctx as JSON is at most ${LIMITS.tokenCtx14} bytes`);
  return { value, key, v14: true, limited: u !== undefined || h !== undefined };
}

/**
 * FW 1.4: a 409 to a login asking for a token with ctx.u can mean that 64 such
 * tokens are live (it also means busy, or not initialised). Said as `uses_limit`,
 * so a UI can ask the person and log in again with usesForce.
 */
function usesLimit(e, form) {
  if (!(e instanceof HemError) || e.status !== 409 || !form || typeof form.value !== 'object' || form.value.u === undefined) return e;
  return new HemError('The module holds 64 live tokens with a limit of uses (or is busy): usesForce ends the oldest', { code: 'uses_limit', status: 409, data: e.data });
}

/** The firmware number out of `fwv` ('Encedo nGINE FW v1.4.0', 'v1.3.1-sim'), or null. */
function parseFirmware(version) {
  const text = String(version?.fwv ?? '').trim();
  const m = /v?(\d+)\.(\d+)\.(\d+)/.exec(text);
  if (!m) return null;
  return { text, major: Number(m[1]), minor: Number(m[2]), patch: Number(m[3]), development: version?.development === true };
}

/** Whether a parsed firmware is `min` ('1.4.0') or later. */
function fwAtLeast(fw, min) {
  if (!fw) return false;
  const [a, b, c] = min.split('.').map(Number);
  return fw.major !== a ? fw.major > a : fw.minor !== b ? fw.minor > b : fw.patch >= c;
}

/** A KID in a path segment: 32 hex characters, or the device answers 400 / 404. */
function checkKid(op, kid) {
  if (!(typeof kid === 'string' && KID_RE.test(kid))) {
    throw new HemError(`${op}: kid is 32 hex characters`, { code: 'invalid_arg' });
  }
}

// --- Main class ---------------------------------------------------------------

/**
 * `mode` on a create, derive or import request says what an asymmetric key may
 * be used for (API 1.3, keymgmt/create, key types). The SDK sends it when, and
 * only when, the caller passes one, and checks it against this table first:
 * the device answers a mode that does not fit the type with a bare 400.
 *
 * - NIST curves: 'ECDH', 'ExDSA' or both; P-256/384/521 also 'HPKE' alone
 *   (an HPKE-only key pair, DEV-503). No mode: neither flag.
 * - ED25519 signs; 'ECDH' adds key agreement (the key is used as X25519).
 * - CURVE25519 / CURVE448 agree keys; 'HPKE' makes them HPKE-only instead.
 * - ML-KEM: 'HPKE' makes an HPKE-only key.
 * - Everything else (ED448, ML-DSA, HMAC, OTP, AES) takes no mode.
 * - 'ECDH_RAW' (DEV-520) is 'ECDH' plus leave for ecdh() to return the raw
 *   secret of this key on a device without the `raw_ecdh_enabled` policy:
 *   every type that agrees keys takes it, with ',ExDSA' where the plain mode
 *   does. What is derived from such a key, or encrypted with it as the main
 *   key, is only as secret as that raw secret (API reference, crypto/ecdh).
 *
 * Import takes no 'HPKE' (a public key needs no flag to be sealed to) and no
 * 'ECDH_RAW' (the raw secret needs the private key); the device answers 400.
 */
const NIST_MODES = ['ECDH', 'ExDSA', 'ECDH,ExDSA', 'ECDH_RAW', 'ECDH_RAW,ExDSA'];
const KEY_MODES = {
  SECP256R1: [...NIST_MODES, 'HPKE'], SECP384R1: [...NIST_MODES, 'HPKE'], SECP521R1: [...NIST_MODES, 'HPKE'],
  SECP256K1: NIST_MODES,
  ED25519: ['ExDSA', 'ECDH', 'ECDH,ExDSA', 'ECDH_RAW', 'ECDH_RAW,ExDSA'],
  CURVE25519: ['ECDH', 'ECDH_RAW', 'HPKE'], CURVE448: ['ECDH', 'ECDH_RAW', 'HPKE'],
  MLKEM512: ['HPKE'], MLKEM768: ['HPKE'], MLKEM1024: ['HPKE'],
};
/** What an import refuses (400): a flag that only a private key can have. */
const NO_IMPORT_MODES = ['HPKE', 'ECDH_RAW', 'ECDH_RAW,ExDSA'];

/** Names of `mode` that only the firmware sets (APPROVAL, POL with a policy) or that wait for a later one (TYPED): 400. */
const DEVICE_ONLY_MODES = ['APPROVAL', 'POL', 'TYPED'];

/**
 * Throw `bad_mode` before the request when a mode does not fit the key type,
 * and return what is sent: the usage part as KEY_MODES writes it, then
 * 'DESCR_RO'. FW 1.4 (DEV-550): `mode` is a list of names in any order, each
 * once; 'DESCR_RO' (DEV-548, a read-only description) goes with every type and
 * needs firmware 1.4 - `v14` says so.
 *
 * @returns {{mode: string|null, v14: boolean}}
 */
function checkMode(type, mode, { importing = false } = {}) {
  if (!mode) return { mode: null, v14: false };
  const names = String(mode).split(',');
  const bad = (what) => new HemError(what, { code: 'bad_mode' });
  if (names.some((n) => !n) || new Set(names).size !== names.length) throw bad(`mode is a list of names separated by commas, each once: '${mode}'`);
  const reserved = names.filter((n) => DEVICE_ONLY_MODES.includes(n));
  if (reserved.length) throw bad(`mode ${reserved.join(', ')} is set by the module itself (APPROVAL, POL with a policy) or not yet taken (TYPED)`);
  const ro = names.includes('DESCR_RO');
  const usage = names.filter((n) => n !== 'DESCR_RO');
  const allowed = (KEY_MODES[type] ?? []).filter(m => !(importing && NO_IMPORT_MODES.includes(m)));
  let picked = null;
  if (usage.length) {
    picked = allowed.find((m) => { const a = m.split(','); return a.length === usage.length && usage.every((n) => a.includes(n)); }) ?? null;
    if (!picked) {
      throw bad(allowed.length
        ? `A key of type ${type} takes mode ${allowed.map(m => `'${m}'`).join(', ')}, not '${usage.join(',')}'`
        : `A key of type ${type} takes no mode, got '${usage.join(',')}'`);
    }
  }
  return { mode: [picked, ro ? 'DESCR_RO' : null].filter(Boolean).join(','), v14: ro };
}

/** The key types a policy with approvers is for: they sign and do nothing else (DEV-489). */
function signsOnly(type, mode) {
  const usage = (mode ?? '').split(',').filter((n) => n && n !== 'DESCR_RO');
  if (/^SECP/.test(type)) return usage.length === 1 && usage[0] === 'ExDSA';
  if (type === 'ED25519') return usage.every((n) => n === 'ExDSA');
  return type === 'ED448' || /^MLDSA/.test(type);
}

/**
 * The fields of FW 1.4 that a key gets when it is made and keeps for good:
 * `nbf` / `exp` (unix seconds, at most 2147483647, exp after nbf; DEV-489)
 * and for createKeyPair `policy` { approvers: [kid of a paired app, 1..8] }.
 * Added to `body`; returns whether any was given (they need firmware 1.4).
 */
function applyKeyLimits(op, body, { nbf = null, exp = null, policy = null }, { allowPolicy = false, type = null, mode = null } = {}) {
  const bad = (what) => new HemError(`${op}: ${what}`, { code: 'invalid_arg' });
  const time = (v, name) => {
    if (!(Number.isInteger(v) && v > 0 && v <= 2_147_483_647)) throw bad(`${name} is unix time in whole seconds, 1..2147483647`);
    return v;
  };
  if (nbf !== null) body.nbf = time(nbf, 'nbf');
  if (exp !== null) body.exp = time(exp, 'exp');
  if (nbf !== null && exp !== null && exp <= nbf) throw bad('exp comes after nbf');
  if (policy !== null) {
    if (!allowPolicy) throw bad('a policy is given only to a key made with createKeyPair');
    const approvers = policy?.approvers;
    const keys = policy && typeof policy === 'object' ? Object.keys(policy) : [];
    if (keys.length !== 1 || !Array.isArray(approvers) || approvers.length < 1 || approvers.length > 8
      || !approvers.every((k) => typeof k === 'string' && KID_RE.test(k)) || new Set(approvers.map((k) => k.toLowerCase())).size !== approvers.length) {
      throw bad('policy is { approvers: [the kid of a paired app, 1..8, each once] }');
    }
    if (!signsOnly(type, mode)) throw bad(`a policy is for a key that only signs (SECP* with mode ExDSA, ED25519 without ECDH, ED448, ML-DSA), not ${type}${mode ? ` mode ${mode}` : ''}`);
    body.policy = { approvers: [...approvers] };
  }
  return nbf !== null || exp !== null || policy !== null;
}

// DEV-535: the scopes the device accepts for each call (firmware API reference
// 1.3, the scope column), so a caller never has to know them. Any cached token
// holding one of them serves the call; with none cached the FIRST is asked for.
// An inner array is one token holding all of its scopes (X-Wing: the key and
// its CURVE25519 half). A function builds the list from the call's arguments.
// Not here, so a token stays the caller's to pass: calls taking "any token"
// (getAttestation, attest, random), storage lock / unlock (the disk is in the
// scope) and HPKE (the recipient decides the scope).
const USE = (kid) => `keymgmt:use:${kid}`;
const SYSTEM_UPGRADE = ['system:upgrade', 'system:config'];
const REQUIRED_SCOPES = Object.freeze({
  getExtAuthMac: ['system:config', 'auth:ext:pair'],
  listExtAuth: ['system:config', 'auth:ext:pair'],
  deleteExtAuth: ['system:config', 'auth:ext:pair'],
  testExtAuth: ['system:config', 'auth:ext:pair'],
  registerExtAuth: ['system:config'],
  createKeyPair: ['keymgmt:gen'],
  importPublicKey: ['keymgmt:imp'],
  // FW 1.4: with `kem` the token also holds keymgmt:use of the ML-KEM key (DEV-538)
  deriveKey: (label, type, kid, opts) => (opts?.kem?.kid
    ? [['keymgmt:derive', USE(opts.kem.kid)], ['keymgmt:gen', USE(opts.kem.kid)]]
    : ['keymgmt:derive', 'keymgmt:gen']),
  updateKey: ['keymgmt:upd'],
  getKeyPublicInfo: (kid) => ['keymgmt:get', 'keymgmt:gen', USE(kid)],
  listKeys: ['keymgmt:list'],
  listKeysAll: ['keymgmt:list'],
  searchKeys: ['keymgmt:search', 'keymgmt:list', 'auth:ext:pair'],
  searchKeysAll: ['keymgmt:search', 'keymgmt:list', 'auth:ext:pair'],
  deleteKey: ['keymgmt:del'],
  exdsaSign: (kid) => [USE(kid)],
  exdsaVerify: (kid) => [USE(kid)],
  ecdh: (kid) => [USE(kid)],          // a stored peer extKid needs no scope of its own
  ecdhHkdf: (kid) => [USE(kid)],
  hmacHash: (kid) => [USE(kid)],
  hmacVerify: (kid) => [USE(kid)],
  mac: (kid) => [USE(kid)],           // FW 1.4 (DEV-492)
  macVerify: (kid) => [USE(kid)],
  cipherEncrypt: (kid) => [USE(kid)],
  cipherDecrypt: (kid) => [USE(kid)],
  cipherWrap: (kid) => [USE(kid)],
  cipherUnwrap: (kid) => [USE(kid)],
  mlkemEncaps: (kid) => [USE(kid)],
  mlkemDecaps: (kid) => [USE(kid)],
  mldsaSign: (kid) => [USE(kid)],
  mldsaVerify: (kid) => [USE(kid)],
  xwingEncaps: (kid, opts) => [[USE(kid), USE(opts?.extKid)]],
  xwingDecaps: (kid, ct, opts) => [[USE(kid), USE(opts?.extKid)]],
  kdf: (kid) => [USE(kid)],
  otp: (kid) => [USE(kid)],
  otpVerify: (kid) => [USE(kid)],
  setUserPassword: ['system:config'],
  getConfig: ['system:config', 'logger:get', 'auth:ext:pair'],
  setConfig: ['system:config'],
  reboot: ['system:config', 'system:upgrade', 'system:shutdown'],
  shutdown: ['system:config', 'system:shutdown'],
  selftest: ['system:config'],
  defragCheck: ['system:config'],
  defragStart: ['system:config'],
  rebootToUsbMode: SYSTEM_UPGRADE,
  uploadFirmware: ['system:upgrade'],
  checkFirmware: SYSTEM_UPGRADE,
  waitFirmwareCheck: SYSTEM_UPGRADE,
  installFirmware: SYSTEM_UPGRADE,
  uploadUi: ['system:upgrade'],
  checkUi: SYSTEM_UPGRADE,
  waitUiCheck: SYSTEM_UPGRADE,
  installUi: SYSTEM_UPGRADE,
  getLoggerKey: ['logger:get'],
  listLogFiles: ['logger:get'],
  getLogFile: ['logger:get'],
  verifyLogFile: ['logger:get'],
  registerDomain: ['system:config'],
});

/** The scopes `REQUIRED_SCOPES` names for a call with these arguments. */
function scopesFor(name, args) {
  const entry = REQUIRED_SCOPES[name];
  return typeof entry === 'function' ? entry(...args) : entry;
}

class HEM {
  #baseUrl;
  #broker;
  #debug;
  #tokenCache = [];
  // DEV-535
  #authorize = null;       // the caller's way to get a token for a scope: (scope) => Promise<string>
  #picked = new Map();     // token the SDK picked -> the scopes it was for (a 401 asks again)
  #renewed = new Map();    // token refused with 401 -> its replacement, for the same call's next request
  #bootSpk = null;         // the spk of the last login challenge: what the remembered K_s and new tokens are bound to
  #fw = undefined;         // FW 1.4: the parsed firmware version (firmware()), null = no number in it; undefined = not read yet
  // DEV-532: the remembered password is the session secret of one device boot,
  // not the X25519 key the password derives to:
  // { eid, spk, iss: base64 user_pk, ks: HMAC CryptoKey (non-extractable), until: ms | null }
  #sessionKey = null;
  #keyCacheTtl = 0;             // DEV-532: seconds, 0 = no limit of the SDK's own
  #allowPlainHttpLogin = false; // DEV-532

  /**
   * @param {string} hsmUrl   Base URL of the Encedo HEM device (e.g. 'https://abc.ence.do')
   * @param {object} [opts]
   * @param {string|Broker} [opts.broker='https://api.encedo.com']  Broker URL, or a Broker instance to share
   * @param {boolean} [opts.debug=false]  Log requests to console
   * @param {number} [opts.keyCacheTtl=0]  How long a remembered password (authorizePassword
   *   `remember`) lasts, in seconds from the moment it was typed. 0 / absent: no limit of the
   *   SDK's own - it lasts until the device reboots or clearKeys().
   * @param {boolean} [opts.allowPlainHttpLogin=false]  Allow authorizePassword / authorizeMaster,
   *   initialize and setUserPassword against an `http://` base URL. Without it they throw
   *   `plain_http_login` before any request: over plain http the eJWT and the token it is
   *   exchanged for can be read on the way. Plain http is a service mode (repairing TLS on a
   *   personalised device, a mock on localhost); set it only for that.
   * @param {(scope: string|string[]) => Promise<string>} [opts.authorize]  DEV-535: called when a
   *   method needs a token (it was called without one), none is cached for any scope it accepts,
   *   and no password is remembered for this device boot. A UI asks the person here - the
   *   password (authorizePassword) or the phone (authorizeRemote) - and returns the token. Without
   *   it such a call throws `auth_password_required`.
   */
  constructor(hsmUrl, { broker = 'https://api.encedo.com', debug = false, keyCacheTtl = 0, allowPlainHttpLogin = false, authorize = null } = {}) {
    this.#baseUrl = hsmUrl.replace(/\/+$/, '');
    this.#broker = broker instanceof Broker ? broker : new Broker(broker, { debug });
    this.#debug = debug;
    // DEV-532
    const ttl = keyCacheTtl ?? 0;
    if (typeof ttl !== 'number' || !Number.isFinite(ttl) || ttl < 0) {
      throw new HemError('keyCacheTtl is a number of seconds, 0 or more', { code: 'invalid_arg' });
    }
    this.#keyCacheTtl = ttl;
    this.#allowPlainHttpLogin = allowPlainHttpLogin === true;
    if (authorize !== null && typeof authorize !== 'function') {
      throw new HemError('authorize is a function (scope) => Promise<token>', { code: 'invalid_arg' });
    }
    this.#authorize = authorize;   // DEV-535
  }

  /** The Broker this instance uses for every api.encedo.com call. */
  get broker() { return this.#broker; }

  // -- Key Cache ---------------------------------------------------------------

  /**
   * Forget the remembered password (the session key of this device boot, DEV-532)
   * and every cached token (e.g. on logout).
   * The CryptoKey object will be garbage-collected; there is no explicit destroy
   * in Web Crypto API — non-extractable keys cannot be read back from memory by JS.
   */
  clearKeys() {
    this.#sessionKey = null;   // DEV-532
    this.#tokenCache = [];
    this.#picked.clear();      // DEV-535
    this.#renewed.clear();
  }

  // -- Tokens the SDK picks itself (DEV-535) -------------------------------------

  /**
   * A token for `name` called with `args`: `token` itself when the caller passed
   * one (null included: no token, where the device allows it), otherwise a
   * cached token holding any scope the call accepts, otherwise one obtained for
   * the first of them.
   */
  async #auto(token, name, ...args) {
    if (token !== undefined) return token;
    const alternatives = scopesFor(name, args);
    for (const scope of alternatives) {
      const hit = this.#cacheFind(scope);
      if (hit) { this.#picked.set(hit, alternatives); return hit; }
    }
    const fresh = await this.#obtain(alternatives[0]);
    this.#picked.set(fresh, alternatives);
    return fresh;
  }

  /** A new token for `scope`: the password remembered for this boot, else the caller's authorize. */
  async #obtain(scope) {
    try {
      return await this.authorizePassword(null, scope);
    } catch (e) {
      // 403: the device gives no token now - after a boot its clock is not set
      // until the check-in (a broker call, so the application's: the callback).
      const handOver = e instanceof HemError && (e.code === 'auth_password_required' || e.code === 'http_403');
      if (!handOver || !this.#authorize) throw e;
    }
    const token = await this.#authorize(scope);
    if (typeof token !== 'string' || !token) {
      throw new HemError(`No token for ${scopeList(scope).join(', ')}`, { code: 'auth_password_required' });
    }
    return token;
  }

  /**
   * The device's `spk`, from a login challenge. The remembered password is
   * K_s = X25519(user_sk, spk), bound to one spk, so another spk makes it
   * worthless: it is dropped, and the next login needs the password again.
   * Tokens stay: firmware 1.4 makes a new spk every 12 h and a token of the
   * previous one lives to its own exp (DEV-533). A token leaves the cache at
   * its exp, or when the device refuses it - that token alone, never the whole
   * cache (owner, 2026-12-25; until then a new spk dropped every token, DEV-535).
   */
  #seeSpk(spk) {
    if (typeof spk !== 'string' || !spk) return;
    if (this.#sessionKey && this.#sessionKey.spk !== spk) this.#sessionKey = null;
    this.#bootSpk = spk;
  }

  // -- Firmware version (FW 1.4) -------------------------------------------------

  /**
   * The firmware the module runs, read once from GET /api/system/version and
   * kept until an install; getVersion() refreshes it. The API has no list of
   * features, so the number decides: an option of firmware 1.4 (a ctx object, a
   * key policy, a validity period...) is never sent to 1.3, which would ignore
   * it without a word and give a token or a key without the limit asked for.
   *
   * @param {object} [opts]
   * @param {boolean} [opts.refresh=false]  Ask the module again
   * @returns {Promise<{text: string, major: number, minor: number, patch: number, development: boolean}|null>}
   *   null when `fwv` holds no version number
   */
  async firmware({ refresh = false } = {}) {
    if (this.#fw === undefined || refresh) await this.getVersion();
    return this.#fw ?? null;
  }

  /** Throw `fw_unsupported` unless the module runs `min` or later: before the request, never a silent fallback. */
  async #needs(min, what) {
    const fw = await this.firmware();
    if (fwAtLeast(fw, min)) return fw;
    throw new HemError(`${what} needs firmware ${min} or later; the module runs ${fw?.text || 'a version the SDK cannot read'}`,
      { code: 'fw_unsupported', data: { needs: min, firmware: fw?.text ?? null } });
  }

  // -- Token Cache -------------------------------------------------------------

  // A token carries one scope or an array of them (DEV-436). The device grants
  // a call when any value of the array matches, so a cached token answers for
  // every scope it holds: one for ['keymgmt:list', 'keymgmt:get'] also serves
  // a later 'keymgmt:get'. What it holds is read from the token itself - the
  // phone may approve less than was asked. `ctx` must match too (tokenCtx's
  // `key`). A token with ctx.u or ctx.h is never cached: it is good for a
  // number of requests or for one message, and only its caller knows how
  // many are left (FW 1.4). The newest token comes first. `spk` is the session
  // key it was issued under: a typed password looks only at tokens of the
  // current one (a token of a previous boot is dead, of a rotation still good).
  #cacheStore(scope, jwt, form = null, spk = this.#bootSpk) {
    if (form?.limited) return;
    const payload = jwtParse(jwt);
    const exp = payload?.exp ?? (Math.floor(Date.now() / 1000) + 300);
    const granted = payload?.scope ?? scope;
    this.#tokenCache.unshift({ scope: granted, scopes: scopeList(granted), ctx: form?.key ?? null, token: jwt, exp, spk });
    this.#cachePurge();
  }

  #cacheFind(scope, form = null, spk = null) {
    if (form?.limited) return null;
    this.#cachePurge();
    const now = Math.floor(Date.now() / 1000);
    const wanted = scopeList(scope);
    const ctx = form?.key ?? null;
    return this.#tokenCache.find(e => e.exp > now && e.ctx === ctx && (!spk || e.spk === spk) && wanted.every(s => e.scopes.includes(s)))?.token ?? null;
  }

  #cachePurge() {
    const now = Math.floor(Date.now() / 1000);
    this.#tokenCache = this.#tokenCache.filter(e => e.exp > now);
  }

  /**
   * What this session can still do without asking the user again: one entry per
   * cached scope, with the second it stops working. The JWTs themselves stay in
   * here — a page has no use for them, and something that can be shown on screen
   * or written to a log should not be a bearer token.
   *
   * @returns {Array<{scope: string|string[], exp: number}>}
   */
  get tokens() {
    this.#cachePurge();
    return this.#tokenCache.map(({ scope, exp }) => ({ scope, exp }));
  }

  /** Remove all cached tokens (e.g. on logout). */
  clearCache() {
    this.#tokenCache = [];
  }

  // -- HTTP --------------------------------------------------------------------

  async #req(method, url, body = null, token = null, opts = {}) {
    token = this.#renewed.get(token) ?? token;   // DEV-535: replaced earlier in the same call
    try {
      return await httpRequest(method, url, { body, token, debug: this.#debug, tag: 'HEM', ...opts });
    } catch (e) {
      // A refused token (401) leaves the cache, that one alone (owner,
      // 2026-12-25): the device rebooted, the token ran out on the way, its
      // uses are spent. DEV-535: one the SDK picked is replaced and the request
      // sent once more; one the caller passed is the caller's to renew.
      if (!token || !(e instanceof HemError) || e.code !== 'http_401') throw e;
      this.#tokenCache = this.#tokenCache.filter(c => c.token !== token);
      const alternatives = this.#picked.get(token);
      if (!alternatives) throw e;
      this.#picked.delete(token);
      const fresh = await this.#obtain(alternatives[0]);
      this.#picked.set(fresh, alternatives);
      this.#renewed.set(token, fresh);
      return httpRequest(method, url, { body, token: fresh, debug: this.#debug, tag: 'HEM', ...opts });
    }
  }

  // -- eJWT generation (PBKDF2 + X25519 ECDH + HMAC-SHA256) -------------------

  /**
   * PBKDF2-SHA256 -> 32-byte seed -> X25519 private CryptoKey + public key (standard base64).
   * Public key = X25519(seed, basePoint) -- same as nacl.box.keyPair.fromSecretKey(seed).publicKey.
   */
  async #deriveX25519(password, salt) {
    // PBKDF2 -> 32-byte seed
    // Convert password to bytes first so we can zero it immediately after importKey
    const passBytes = strToBytes(password);
    const passKey = await crypto.subtle.importKey(
      'raw', passBytes, 'PBKDF2', false, ['deriveBits']
    );
    passBytes.fill(0);   // zero UTF-8 bytes of password; CryptoKey holds no reference to them

    const seedBytes = new Uint8Array(await crypto.subtle.deriveBits(
      { name: 'PBKDF2', salt: strToBytes(salt), iterations: PBKDF2_ITERATIONS, hash: 'SHA-256' },
      passKey, 256
    ));

    // Import seed as X25519 private key (non-extractable), then zero the raw seed
    const privKey = await x25519PrivKey(seedBytes);
    seedBytes.fill(0);   // seed no longer needed; privKey is non-extractable CryptoKey

    // Derive public key: X25519(seed, basePoint=9) -- no JWK export needed
    const pubKeyBytes = await x25519(privKey, X25519_BASE_POINT);
    const pubkeyB64 = toB64(pubKeyBytes);   // standard base64 (matches PHP base64_encode)

    return { privKey, pubkeyB64 };
  }

  /**
   * Build eJWT: base64url(header).base64url(payload).HMAC-SHA256sig
   * Header is { ecdh: 'x25519' } -- matches JS reference implementation.
   * `hmacKey` is the shared secret X25519(seed, devicePubkey) -- same as
   * nacl.scalarMult(seed, remotePub) -- imported by sessionHmacKey (DEV-532).
   */
  async #buildEjwt(hmacKey, payload) {
    // Header matches jwt_generate_hs256 reference: adds alg+typ to the caller-supplied fields
    const hdr = toB64url(strToBytes(JSON.stringify({ ecdh: 'x25519', alg: 'HS256', typ: 'JWT' })));
    const bdy = toB64url(strToBytes(JSON.stringify(payload)));
    const input = `${hdr}.${bdy}`;

    // HMAC-SHA256(input, sharedSecret)
    const sig = await crypto.subtle.sign('HMAC', hmacKey, strToBytes(input));

    return `${input}.${toB64url(new Uint8Array(sig))}`;
  }

  // DEV-532: a password or the 24 words over plain http are refused unless the
  // caller said otherwise - the eJWT and the token that comes back travel in the
  // clear. Login, initialisation and a password change. Checked before any
  // request; a cached token needs none and is still served.
  #refusePlainHttp(what) {
    if (this.#allowPlainHttpLogin || !/^http:\/\//i.test(this.#baseUrl)) return;
    throw new HemError(`${what} over plain http is refused (options.allowPlainHttpLogin)`, { code: 'plain_http_login' });
  }

  // -- Authorization: Password -------------------------------------------------

  /**
   * Authenticate with a local password and obtain a scoped JWT token.
   *
   * Two-step HEM flow:
   *   1. GET  /api/auth/token  -> challenge { eid, spk, jti }
   *   2. POST /api/auth/token  { auth: eJWT } -> { token: JWT }
   *
   * The resulting JWT is cached automatically.
   *
   * @param {string} password    Local password (plain text)
   * @param {string|string[]} scope  e.g. 'keymgmt:list', 'keymgmt:use:<KID>', or 1..8 of them
   *   in an array for one token that does several things (both keys of X-Wing / HPKE)
   * @param {object} [opts]
   * @param {number} [opts.expSeconds=300]  Requested token lifetime (the device's own
   *   default without one would be 60 s)
   * @param {string|object} [opts.ctx]  What the token is for, copied into it: a text of
   *   1..64 bytes of UTF-8 (1..255 on firmware 1.4), or on firmware 1.4 an object that also
   *   limits the token - `{ l: 'label', u: <uses>, h: messageHash(msg) }` (DEV-540 / DEV-559).
   *   A token with `u` or `h` is not cached: each call makes a new one.
   * @param {boolean} [opts.usesForce=false]  Firmware 1.4: when 64 tokens with `ctx.u` are live,
   *   end the oldest instead of the 409 (`uses_limit`) the login gets without it
   * @param {boolean} [opts.remember=true]  Remember the password for the scopes
   *   that follow. With `false` it is used for this call alone and the next
   *   scope needs the password typed again — v1's "save password for this
   *   session", unticked. Tokens are cached either way. What is remembered is
   *   the session key of this device boot (DEV-532), not the password or the
   *   key it derives to: after the device reboots, after `keyCacheTtl` seconds
   *   (a constructor option) or after clearKeys(), a call without the password
   *   throws `auth_password_required`.
   * @returns {Promise<string>}  JWT token
   * @throws {HemError} `auth_password_required` without a password and nothing
   *   remembered for this device boot; `plain_http_login` against an `http://`
   *   base URL without `allowPlainHttpLogin` (a cached token is still returned);
   *   `fw_unsupported` for a ctx object, a ctx over 64 bytes or usesForce on
   *   firmware 1.3; `uses_limit` (409) when 64 limited tokens are live
   */
  async authorizePassword(password, scope, opts) {
    const { expSeconds = 300, remember = true, ctx = null, usesForce = false } = optsArg('authorizePassword', arguments, 2);
    checkScope(scope);
    const form = tokenCtx('authorizePassword', ctx);
    // Without a password any live token will do. With one typed, only a token of
    // the current session key: after a reboot a cached token is dead, and a
    // person signing in again must not get it (2026-11-25, Manager sign-in).
    if (!password) {
      const cached = this.#cacheFind(scope, form);
      if (cached) return cached;
    }
    if (form?.v14 || usesForce) await this.#needs('1.4.0', usesForce ? 'usesForce' : 'This ctx');

    // DEV-532: without a password only a remembered session key will do. One
    // that is gone or out of its keyCacheTtl is known without asking the device.
    const remembered = () => {
      const s = this.#sessionKey;
      if (s && (s.until === null || Date.now() < s.until)) return s;
      this.#sessionKey = null;
      throw new HemError('Password required (no remembered password for this device boot)', { code: 'auth_password_required' });
    };
    this.#refusePlainHttp('Password login');   // DEV-532: before any request (a cached token was served above)
    if (!password) remembered();

    // Phase 1 -- get challenge (always needed for fresh jti + spk)
    const challenge = await this.#req('GET', `${this.#baseUrl}/api/auth/token`);
    this.#seeSpk(challenge?.spk);   // a new spk makes the remembered K_s worthless
    // { eid: string (stable salt), spk: base64 (device X25519 pubkey), jti: string (nonce) }
    if (password) {
      const cached = this.#cacheFind(scope, form, challenge.spk);
      if (cached) return cached;
    }

    // Sign with the password, or with what a previous call kept. Whether to keep
    // it is the caller's to decide: a UI that offers "remember the password for
    // this session" keeps it and never asks again, one that does not asks for
    // every scope, and with `remember: false` nothing outlives this call. Tokens
    // are cached either way, so the same scope is not asked about twice.
    // DEV-532: what is kept is K_s = X25519(user_sk, spk), the HMAC key of this
    // device boot, not user_sk: a new spk (a reboot) makes it worthless.
    let session;
    if (password) {
      const typedAt = Date.now();
      let derived = await this.#deriveX25519(password, challenge.eid);
      session = {
        eid: challenge.eid,
        spk: challenge.spk,
        iss: derived.pubkeyB64,
        ks: await sessionHmacKey(derived.privKey, challenge.spk),
        until: this.#keyCacheTtl > 0 ? typedAt + this.#keyCacheTtl * 1000 : null,
      };
      derived = null;   // the X25519 private key is not kept anywhere
      // Note: JS strings are immutable — the password primitive cannot be zeroed here.
      // The caller should not hold a long-lived reference to it.
    } else {
      session = remembered();
      if (session.eid !== challenge.eid || session.spk !== challenge.spk) {   // another device, or it rebooted
        this.#sessionKey = null;
        throw new HemError('Password required (no remembered password for this device boot)', { code: 'auth_password_required' });
      }
    }
    const token = await this.#authorizeWithSession(session, challenge, scope, expSeconds, form, usesForce);
    // DEV-532: remembered only once the device took it - a refused password is
    // not kept and does not replace the remembered one.
    if (password && remember) this.#sessionKey = session;
    return token;
  }

  // -- Authorization: Master secret (the 24 words) ------------------------------

  /**
   * Authenticate with the master secret from the Proof of Personalization.
   *
   * The words decode to the 32 bytes that ARE the master private key, so this
   * is the same two-step flow as authorizePassword with a different key source.
   * A wrong word is caught before any request: mnemonicToEntropy throws
   * `mnemonic_invalid` (naming the word) or `mnemonic_checksum`.
   *
   * The master key is the device's admin identity: it authorises anything,
   * including a new user password. Do not cache the mnemonic anywhere.
   *
   * @param {string} mnemonic   12-24 BIP39 words
   * @param {string|string[]} scope  As authorizePassword
   * @param {object} [opts]
   * @param {number} [opts.expSeconds=300]  As authorizePassword
   * @param {string|object} [opts.ctx]  As authorizePassword
   * @param {boolean} [opts.usesForce=false]  As authorizePassword
   * @param {boolean} [opts.legacy=false]  Device personalised by the v1 Manager,
   *   whose master key came from the BIP39 seed at a one-nibble offset.
   * @returns {Promise<string>}  JWT token
   * @throws {HemError} `plain_http_login` against an `http://` base URL without
   *   `allowPlainHttpLogin` (DEV-532) - the master secret over plain http is
   *   exposed the same way a password is. Nothing is remembered for later calls.
   */
  async authorizeMaster(mnemonic, scope, opts) {
    const { expSeconds = 300, legacy = false, ctx = null, usesForce = false } = optsArg('authorizeMaster', arguments, 2);
    checkScope(scope);
    const form = tokenCtx('authorizeMaster', ctx);
    this.#refusePlainHttp('Master secret login');   // DEV-532: before any request
    if (form?.v14 || usesForce) await this.#needs('1.4.0', usesForce ? 'usesForce' : 'This ctx');
    // No cache read here, deliberately. A cached token for this scope may have
    // come from the password, and a caller asking to authorise with the master
    // secret is asking for that key in particular — handing back a token the
    // words never touched would be a lie about who authorised what. The result
    // is cached, so what follows still reuses it.
    const seed = legacy ? await legacyMasterSeed(mnemonic) : await mnemonicToEntropy(mnemonic);
    if (seed.length !== 32) {
      throw new HemError('The master secret must be 24 words (256 bits)', { code: 'mnemonic_invalid', data: { bytes: seed.length } });
    }
    let keys = await keysFromSeed(seed);
    seed.fill(0);

    const challenge = await this.#req('GET', `${this.#baseUrl}/api/auth/token`);
    this.#seeSpk(challenge?.spk);   // a new spk makes the remembered K_s worthless
    // DEV-532: the same K_s signing path as a password, used for this call only -
    // the master key's session key is never written to #sessionKey.
    const session = { iss: keys.pubkeyB64, ks: await sessionHmacKey(keys.privKey, challenge.spk) };
    keys = null;
    return this.#authorizeWithSession(session, challenge, scope, expSeconds, form, usesForce);
  }

  /**
   * Sign the device's challenge with the session key `ks` (HMAC key K_s) as
   * `iss` and exchange it for a scoped token. DEV-532: was #authorizeWithKeys.
   */
  async #authorizeWithSession({ iss, ks }, challenge, scope, expSeconds, form = null, usesForce = false) {
    const iat = Math.floor(Date.now() / 1000) - 5;   // -5s for clock drift
    const payload = {
      jti: challenge.jti,
      aud: challenge.spk,
      exp: iat + expSeconds,
      iat,
      iss,   // our X25519 public key as standard base64
      scope,
    };
    if (form) payload.ctx = form.value;
    if (usesForce) payload.uses_force = true;   // FW 1.4: an instruction for this login, a claim of the auth JWT

    const ejwt = await this.#buildEjwt(ks, payload);   // DEV-532
    let resp;
    try {
      resp = await this.#req('POST', `${this.#baseUrl}/api/auth/token`, { auth: ejwt });
    } catch (e) {
      throw usesLimit(e, form);
    }

    if (!resp.token) throw new HemError('No token in auth response', { code: 'auth_failed' });

    this.#cacheStore(scope, resp.token, form, challenge.spk);
    return resp.token;
  }

  // -- Checkin (clock sync + connection test) ----------------------------------

  /**
   * Perform a 3-step checkin: tests HSM connection, tests broker, and synchronises clocks.
   * Must be called once after construction, before any other operation.
   *
   * Mirrors PHP hem_checkin():
   *   1. GET  /api/system/checkin          -> must have { check }
   *   2. POST {broker}/checkin             -> must have { checked }
   *   3. POST /api/system/checkin          -> must have { status }
   *
   * Resolves with the device's step-3 answer. Besides `status` it may carry
   * `newfws` / `newuis`: a newer firmware / UI image is available, and the
   * value is what Broker.download() takes.
   *
   * Without a reachable broker this throws `broker_error` (or `network`);
   * a device behind an air gap still authorises with a password afterwards.
   *
   * @returns {Promise<{status: string, newfws?: string, newuis?: string, [key: string]: any}>}
   */
  async hemCheckin() {
    const step1 = await this.#req('GET', `${this.#baseUrl}/api/system/checkin`);
    if (!step1.check) throw new HemError('HSM checkin failed (no check field)', { code: 'checkin_error' });

    const step2 = await this.#broker.checkin(step1);
    if (!step2.checked) throw new HemError('Broker checkin failed (no checked field)', { code: 'broker_error' });

    const step3 = await this.#req('POST', `${this.#baseUrl}/api/system/checkin`, step2);
    if (!step3.status) throw new HemError('HSM checkin step 3 failed (no status field)', { code: 'checkin_error' });

    return step3;
  }

  // -- System: Attestation -----------------------------------------------------

  /**
   * The device certificate and a fresh attestation token (`genuine`). PPA:
   * `crt` once the chip is provisioned, `csr` and `key` before. EPA: `crt` (the
   * HEM attestation certificate) when the bootstrap `att.crt` matched, `csr` of
   * the attestation key without one; never `key`. DIAG (R&D) builds return
   * `csr` always - and on a PPA `key` - next to `crt`, so tell a provisioned
   * device by `crt`, not by the absence of `csr`. `genuine` is `<SKID>.<TS>.<SIG>`, or with a nonce of
   * ours `<nonce>.<SKID>.<TS>.<SIG>` - bound to this request, so it cannot be
   * replayed; verify it with the public key of `crt`.
   *
   * Any valid token (none before personalisation).
   *
   * @param {string|null} token
   * @param {object} [opts]
   * @param {Uint8Array} [opts.nonce]  32..64 random bytes
   * @returns {Promise<{genuine: string, crt?: string, csr?: string, key?: string}>}  base64 DER
   */
  async getAttestation(token, { nonce = null } = {}) {
    if (nonce && (nonce.length < 32 || nonce.length > 64)) {
      throw new HemError(`getAttestation: nonce is ${nonce.length} bytes, must be 32..64`, { code: 'invalid_arg' });
    }
    const path = nonce ? `/api/system/config/attestation/${toB64url(nonce)}` : '/api/system/config/attestation';
    return this.#req('GET', `${this.#baseUrl}${path}`, null, token);
  }

  /**
   * An attestation JWT: the device signs (ES256, its device key - the
   * secure element on a PPA, the attestation key on an EPA) who it is and,
   * with `kid`, one of its keys, with a proof that it holds that key's
   * private half. Attest.prepare() makes the request, Attest.verify() checks
   * the answer.
   *
   * Any valid token (none before personalisation, then without kid); with
   * kid: 'keymgmt:use:<kid>' and TLS.
   *
   * @param {string|null} token
   * @param {object} request  As Attest.prepare() returns it:
   * @param {Uint8Array} request.nonce  32..64 bytes, copied into the token
   * @param {string} request.aud        The verifier, 1..64 printable ASCII
   * @param {string} [request.kid]
   * @param {boolean} [request.includeMetadata]  The key's label and description too
   * @param {object} [request.popArgs]  {} = signature; { verifierEphPub } = ECDH-MAC;
   *   { ciphertext } = ML-KEM MAC; { enc } = HPKE export (all bytes)
   * @param {string[]} [request.scope]  Firmware 1.4 (DEV-542): only these blocks go into the
   *   token - 'key' (needs kid), 'assurance' (the device's assurance alone) or 'device',
   *   'auth', 'metadata' (needs kid), 'host' (hostname, bridge, and over HTTPS the
   *   certificate's names and SPKI hash). Absent: the token as on 1.3.
   * @returns {Promise<string>}  The JWT
   */
  async attest(token, { nonce, aud, kid = null, includeMetadata = false, popArgs = null, scope = null } = {}) {
    if (!(nonce instanceof Uint8Array) || nonce.length < 32 || nonce.length > 64) {
      throw new HemError('attest: nonce is 32..64 bytes', { code: 'invalid_arg' });
    }
    const body = { nonce: toB64(nonce), aud };
    if (kid) body.kid = kid;
    if (includeMetadata) body.include_metadata = true;
    if (popArgs) body.pop_args = popArgsBody(popArgs);
    const sc = checkAttestScope('attest', scope, kid);
    if (sc) { body.scope = sc; await this.#needs('1.4.0', 'An attestation scope'); }
    const ret = await this.#req('POST', `${this.#baseUrl}/api/system/config/attestation`, body, token);
    if (typeof ret?.attestation !== 'string') throw new HemError('No attestation in the answer', { code: 'attest_error' });
    return ret.attestation;
  }

  // -- Authorization: Remote (mobile push via broker) --------------------------

  /**
   * Authenticate via mobile push notification (ExtAuth / broker polling).
   * No local crypto required -- the mobile app handles the signing.
   * Requires hemCheckin() to have been called first.
   *
   * Flow:
   *   1. GET  {broker}/notify/session         -> { epk } (broker session pubkey)
   *   2. POST /api/auth/ext/request { epk, scope, ctx?, note? } -> challenge
   *   3. POST {broker}/notify/event/new       -> { eventid }
   *   4. Poll GET {broker}/notify/event/check/{eventid}  (202 = pending, 200 = done)
   *   5. POST /api/auth/ext/token { authreply } -> { token: JWT }
   *
   * Cancelling (`signal`) or running out of time withdraws the event from the
   * broker, so the phone stops showing a request nobody is waiting for. Both
   * reject with HemError: code `aborted` or `timeout`; a refusal on the phone
   * is `denied`. The phone may approve less than was asked (the token holds
   * what it approved); a token holding a value that was not asked for is
   * refused here with `scope_widened` - the firmware does not compare them.
   *
   * @param {string|string[]} scope  As authorizePassword
   * @param {object} [opts]
   * The phone is told what the approval needs through `ctx` (the device has no
   * field of its own for it): `require: { uv: 'bio' }` appends `uv=bio` -
   * a fingerprint / face at this approval - and `{ uv: 'pin' }` `uv=pin` - the
   * app's PIN or biometrics - joined to a caller's `ctx` with ';'. This is a
   * request to the app, not a guarantee: what the app did is in the token's
   * `actx`, signed by the app, and that is what a verifier checks.
   *
   * Firmware 1.4 takes `ctx` as an object (DEV-540 / DEV-559), and there
   * `require` and `ttl` become its `uv` and `t` (a text ctx goes in as `l`):
   * the device then holds the token to them - `t` cuts a later `exp` the person
   * chose - instead of passing words the app may read. An Authenticator that
   * knows only the text ctx may not show such a request at all. Without
   * `require`, `ttl` or an object the request is the same as on 1.3.
   *
   * @param {string|object} [opts.ctx]  A text of 1..64 bytes of UTF-8 (1..255 on firmware 1.4),
   *   copied into the token; or on firmware 1.4 an object `{ l, u, h, t, uv }` (see
   *   authorizePassword; `t` 60..43200 s and `uv` 'bio' | 'pin' are for the phone only).
   *   A token with `u` or `h` is not cached.
   * @param {{uv?: 'bio'|'pin'}} [opts.require]  What the app must ask of its user
   * @param {string} [opts.note]       1..128 bytes of UTF-8 shown with the request on the phone
   * @param {Function} [opts.onNarrowed] Called with { asked, granted, missing, token } when the
   *   phone approved less than was asked: values left out, or a drive without writing
   *   (`missing` lists the asked values not granted as they were). The token is still
   *   returned - tell the person what was not approved, or ask again.
   * @param {boolean} [opts.requireAll=false]  Treat less than was asked as a failure:
   *   throws `scope_narrowed` (its `data` is the object onNarrowed gets) and caches nothing.
   * @param {number} [opts.ttl]        How long the token should live, 60..43200 s, sent as
   *   `ttl=<s>` in ctx: the Authenticator starts its period choice there (15 min without
   *   it), the person may choose another. The module cuts any token at 12 h. On firmware
   *   1.4 it is `ctx.t`: the longest lifetime, which the module enforces.
   * @param {boolean} [opts.usesForce=false]  Firmware 1.4: send `uses_force` with the
   *   authreply - when 64 tokens with `ctx.u` are live, the oldest is ended
   * @param {() => boolean|Promise<boolean>} [opts.onUsesLimit]  Firmware 1.4: called when
   *   ext/token answers 409 to a token with `ctx.u` (64 such tokens live, or the device
   *   busy). Resolve true - after asking the person - and the same approval is sent again
   *   with `uses_force`; otherwise the call throws `uses_limit`. The approval is good for
   *   180 s from the request.
   * @param {number} [opts.pollInterval=2000]  Poll interval in ms
   * @param {number} [opts.pollTimeout=60000]  Max wait time in ms
   * @param {Function} [opts.onPending]        Called each poll while waiting (no args)
   * @param {Function} [opts.onEvent]          Called once with the broker event id
   * @param {AbortSignal} [opts.signal]        Cancels the wait
   * @returns {Promise<string>}  JWT token
   */
  async authorizeRemote(scope, {
    ctx = null,
    require: need = null,
    note = null,
    ttl = null,
    usesForce = false,
    onUsesLimit = null,
    onNarrowed = null,
    requireAll = false,
    pollInterval = 2_000,
    pollTimeout = 60_000,
    onPending = null,
    onEvent = null,
    signal = null,
  } = {}) {
    checkScope(scope);
    if (note !== null && !inUtf8Len(note, 1, LIMITS.remoteNote)) {
      throw new HemError(`authorizeRemote: note is 1..${LIMITS.remoteNote} bytes of UTF-8`, { code: 'invalid_arg' });
    }
    // The text form of 1.3, unless the caller gave an object, or asks for uv / t
    // of a module that holds the token to them (firmware 1.4).
    const object = ctx !== null && typeof ctx === 'object';
    const asObject = object || ((need != null || ttl != null) && fwAtLeast(await this.firmware().catch(() => null), '1.4.0'));
    const form = tokenCtx('authorizeRemote', asObject ? remoteObject(ctx, need, ttl) : remoteCtx(ctx, need, ttl), { remote: true });
    if (form?.v14 || usesForce) await this.#needs('1.4.0', usesForce ? 'usesForce' : 'This ctx');
    const cached = this.#cacheFind(scope, form);
    if (cached) return cached;

    // Step 1: broker session EPK
    const session = await this.#broker.session();

    // Step 2: the device seals the scope for every paired phone. How long the
    // token lives is the phone's answer (`exp` of its authreply), not ours.
    const request = { ...session, scope };
    if (form) request.ctx = form.value;
    if (note) request.note = note;
    const challenge = await this.#req('POST', `${this.#baseUrl}/api/auth/ext/request`, request);

    // Step 3: forward challenge to broker -> eventid
    const { eventid } = await this.#broker.eventNew(challenge);
    if (!eventid) throw new HemError('No eventid from broker', { code: 'broker_error' });
    if (onEvent) onEvent(eventid);

    // Step 4: poll; on cancel or timeout withdraw the event
    let result;
    try {
      result = await this.#broker.waitEvent(eventid, { pollInterval, pollTimeout, onPending, signal });
    } catch (e) {
      await this.#broker.eventDelete(eventid).catch(() => {});
      throw e;
    }

    // Step 5a: check denial
    if (result.deny) throw new HemError('Auth denied by user', { code: 'denied' });
    if (!result.authreply) throw new HemError('Missing authreply', { code: 'broker_error' });

    // Step 5b: exchange authreply for JWT. FW 1.4: a 409 to a token with ctx.u
    // may be the 64 live limited tokens - the approval stands, and is sent once
    // more with uses_force when the caller says so.
    const exchange = (force) => this.#req('POST', `${this.#baseUrl}/api/auth/ext/token`,
      force ? { authreply: result.authreply, uses_force: true } : { authreply: result.authreply });
    let resp;
    try {
      resp = await exchange(usesForce);
    } catch (e) {
      const limit = usesForce ? e : usesLimit(e, form);
      if (limit === e || limit.code !== 'uses_limit') throw limit;
      if (!onUsesLimit || !(await onUsesLimit())) throw limit;
      resp = await exchange(true);
    }

    if (!resp.token) throw new HemError('No token in ext/token response', { code: 'auth_failed' });

    // The phone may approve less than was asked - the cache keys the token on what it holds. More than was asked
    // is refused here: the firmware takes the phone's answer as it is (a decision, DEV-519), the SDK checks it.
    const granted = scopeList(jwtParse(resp.token)?.scope ?? scope);
    const asked = scopeList(scope);
    const extra = granted.filter((g) => !asked.some((a) => scopeCovers(a, g)));
    if (extra.length) {
      throw new HemError(`authorizeRemote: the token carries scope that was not asked for: ${extra.join(' ')}`, { code: 'scope_widened' });
    }
    // Less than was asked (values left out on the phone, a drive read-only): say so.
    const missing = asked.filter((a) => !granted.includes(a));
    if (missing.length) {
      const narrowed = { asked, granted, missing, token: resp.token };
      if (onNarrowed) onNarrowed(narrowed);
      if (requireAll) throw new HemError(`authorizeRemote: the phone did not approve ${missing.join(' ')}`, { code: 'scope_narrowed', data: narrowed });
    }

    this.#cacheStore(scope, resp.token, form);
    return resp.token;
  }

  // -- Initialization (TOE provisioning) ---------------------------------------

  /**
   * Initialize (provision) a factory-fresh HEM device.
   *
   * Two-step flow, mirrors PHP T-2:
   *   1. GET  /api/auth/init  -> challenge { eid, spk, jti, exp }
   *   2. POST /api/auth/init  { init: eJWT } -> result
   *
   * The eJWT carries a `cfg` block and is signed with the ADMIN key. The public
   * keys are written into `cfg` as `masterkey` / `userkey` automatically.
   *
   * The admin (master) identity should be a BIP39 master secret: call
   * generateMnemonic(), show the words, print them, and pass them here. Those
   * 24 words decode to the 32 bytes that ARE the master private key, so any
   * BIP39 tool can recover it and a mistyped word is caught by the checksum.
   * A password string is still accepted (PBKDF2, salt = challenge.eid) for
   * callers that want one.
   *
   * @param {string|{mnemonic: string}|{entropy: Uint8Array}} admin  Master secret
   * @param {string} userPassword   Local user passphrase
   * @param {object} [cfg]          Device config (API 1.3, POST /api/auth/init): user, email,
   *                                hostname, origin, trusted_ts, trusted_backend, allow_keysearch;
   *                                PPA also ip, storage_mode, storage_disk0size, dnsd; optional
   *                                ctx, cc_mode (0..15), policy (set once: 'raw_ecdh_enabled',
   *                                'pubkey_in_search', 'pubkey_in_list'), gen_csr. masterkey /
   *                                userkey are filled in and override any value passed here.
   *                                Firmware 1.4 also: csr_key ('p-256' | 'p-384', the TLS key of
   *                                gen_csr), allow_bridge, policy 'usbmode_disabled' /
   *                                'fw_upgrade_disabled' (close the upgrade paths until a wipe) -
   *                                csr_key p-384 and those policies throw `fw_unsupported` on
   *                                firmware 1.3, which would ignore them.
   * @returns {Promise<{instanceid: string, token: string, csr?: string, genuine?: string,
   *          reboot_required?: boolean}>}  The token (system:config, 8 h) is also cached
   * @throws {HemError} `plain_http_login` against an `http://` base URL without
   *   `allowPlainHttpLogin` (DEV-532), before any request
   */
  async initialize(admin, userPassword, cfg = {}) {
    this.#refusePlainHttp('Initialisation');   // DEV-532: before any request
    // Refused on 1.3 what it would ignore and the owner would count on: a P-384 key, a closed upgrade
    // path. allow_bridge is not among them: the playground simulator (1.3.1) takes it (2026-12-18).
    const later = (cfg.csr_key !== undefined && cfg.csr_key !== 'p-256' ? ['csr_key'] : [])
      .concat((cfg.policy ?? []).filter((p) => p === 'usbmode_disabled' || p === 'fw_upgrade_disabled'));
    if (later.length) await this.#needs('1.4.0', later.join(', '));
    // Phase 1 -- challenge
    const challenge = await this.#req('GET', `${this.#baseUrl}/api/auth/init`);
    // { eid: string (salt), spk: base64 (device X25519 pubkey), jti, exp }

    // The admin (master) identity: the 24 words, raw entropy, or a password.
    let adminKeys;
    if (typeof admin === 'string') {
      adminKeys = await this.#deriveX25519(admin, challenge.eid);
    } else if (admin?.mnemonic) {
      const entropy = await mnemonicToEntropy(admin.mnemonic);
      if (entropy.length !== 32) throw new HemError('The master secret must be 24 words (256 bits)', { code: 'mnemonic_invalid' });
      adminKeys = await keysFromSeed(entropy);
      entropy.fill(0);
    } else if (admin?.entropy instanceof Uint8Array) {
      if (admin.entropy.length !== 32) throw new HemError('The master secret must be 32 bytes', { code: 'mnemonic_invalid' });
      adminKeys = await keysFromSeed(admin.entropy);
    } else {
      throw new HemError('initialize needs a master secret: { mnemonic }, { entropy } or a password string', { code: 'mnemonic_invalid' });
    }

    // The user identity is always a password (PBKDF2 salt = challenge.eid)
    const user = await this.#deriveX25519(userPassword, challenge.eid);

    const payload = {
      jti: challenge.jti,
      aud: challenge.spk,
      exp: challenge.exp,
      iat: Math.floor(Date.now() / 1000),
      iss: adminKeys.pubkeyB64,
      cfg: {
        ...cfg,
        masterkey: adminKeys.pubkeyB64,
        userkey: user.pubkeyB64,
      },
    };

    // eJWT signed with the ADMIN key
    const ejwt = await this.#buildEjwt(await sessionHmacKey(adminKeys.privKey, challenge.spk), payload);   // DEV-532
    const result = await this.#req('POST', `${this.#baseUrl}/api/auth/init`, { init: ejwt });
    // The answer carries a system:config token (8 h): what the personalisation
    // does next (format wait, domain, certificate) needs no second sign-in.
    if (result?.token) this.#cacheStore('system:config', result.token);
    return result;
  }

  // -- External Authenticator: Registration ------------------------------------

  /**
   * Register (pair) a new external authenticator (mobile app) with the device.
   *
   * Full flow, mirrors PHP T-5:
   *   1. GET  /api/system/config              -> { eid, user, email, hostname }
   *   2. POST {broker}/notify/session         -> { epk }
   *   3. POST /api/auth/ext/init { epk }       -> challenge { eid, request }
   *   4. POST {broker}/notify/register/init    -> { rid, link }
   *   5. onQrCode(qrText, qrPayload) — caller renders the QR for the mobile app
   *   6. Poll {broker}/notify/register/check/{rid}  (202 pending, 200 done)
   *   7. POST /api/auth/ext/validate { pid, reply } -> confirmation
   *   8. POST {broker}/notify/register/finalise/{rid} -> done
   *
   * @param {string} token  Bearer JWT with the 'system:config' scope
   * @param {object} [opts]
   * @param {Function} [opts.onQrCode]         Called with (qrText, qrPayload).
   *   qrText is the exact JSON string to encode into the QR code (scanned by the
   *   mobile authenticator); qrPayload is the same data as an object.
   * @param {Function} [opts.onReply]          Called with (code, pid) once the phone has
   *   answered and before the device is told: `code` is pairingCode() of the
   *   phone's reply, the six digits the phone shows. Resolve true to go on,
   *   false to stop - the device never learns the phone's key and this throws
   *   `pair_refused`. Without it the pairing completes as before.
   * @param {number}   [opts.pollInterval=5000]  Poll interval in ms
   * @param {number}   [opts.pollTimeout=60000]  Max wait time in ms
   * @param {Function} [opts.onPending]        Called each poll while waiting
   * @param {AbortSignal} [opts.signal]        Cancels the polling loop
   * @returns {Promise<object>}  Finalisation result from the broker
   */
  async registerExtAuth(token, {
    onQrCode = null,
    onReply = null,
    pollInterval = 5_000,
    pollTimeout = 60_000,
    onPending = null,
    signal = null,
  } = {}) {
    token = await this.#auto(token, 'registerExtAuth');   // DEV-535: none passed - the SDK picks it
    // Step 1 -- device config (need eid + metadata for the QR)
    const config = await this.#req('GET', `${this.#baseUrl}/api/system/config`, null, token);
    if (!config.eid) throw new HemError('No eid in device config', { code: 'ext_register_error' });

    // Step 2 -- broker session EPK
    const session = await this.#broker.session(config.eid);
    const { epk } = session;
    if (!epk) throw new HemError('No epk from broker', { code: 'broker_error' });

    // Step 3 -- device ext-auth challenge
    const challenge = await this.#req('POST', `${this.#baseUrl}/api/auth/ext/init`, { epk }, token).catch((e) => this.#tooManyPhones(e));

    // Step 4 -- broker registration session -> rid + QR link
    const reg = await this.#broker.registerInit({ epk, eid: challenge.eid, request: challenge.request });
    const { rid, link } = reg;
    if (!rid) throw new HemError('No rid from broker', { code: 'broker_error' });

    // Step 5 -- build the QR payload and hand it to the caller to render.
    // The payload MUST be byte-identical to the reference implementation: the
    // mobile authenticator app scans this exact JSON. Key order (link, hash,
    // user, email, hostname) matches PHP json_encode() of the source array.
    // `hash` is base64(SHA-256(request)): the phone checks the request it later
    // fetches from the broker against what it scanned.
    // The SDK only produces the data; rendering the QR image is out of scope.
    const qrPayload = {
      link,
      hash: toB64(await sha256(strToBytes(challenge.request))),
      user: config.user,
      email: config.email,
      hostname: config.hostname,
    };
    if (onQrCode) onQrCode(JSON.stringify(qrPayload), qrPayload);

    // Step 6 -- poll until the mobile app scans the QR
    const reply = await this.#broker.waitRegistration(rid, { pollInterval, pollTimeout, onPending, signal });
    if (!reply.pid || !reply.reply) throw new HemError('Missing pid/reply from broker', { code: 'broker_error' });

    // Step 6b -- the person compares the code on both screens before the device takes the key
    if (onReply && !(await onReply(await pairingCode(reply.reply), reply.pid))) {
      throw new HemError('Pairing stopped: the code on the phone did not match', { code: 'pair_refused' });
    }

    // Step 7 -- validate the pairing on the device
    const confirmation = await this.#req('POST', `${this.#baseUrl}/api/auth/ext/validate`,
      { pid: reply.pid, reply: reply.reply }, token).catch((e) => this.#tooManyPhones(e));

    // Step 8 -- finalise the pairing on the broker
    return this.#broker.registerFinalise(rid, confirmation);
  }

  /**
   * Obtain MAC data that authenticates this device to the notification broker.
   * The returned object is what Broker.subscribersList / subscribersDelete take;
   * listExtAuth() and deleteExtAuth() below do the whole round trip.
   *
   * Fetches the device `eid`, opens a broker session for an ephemeral key, then
   * calls POST /api/auth/ext/mac -- same broker handshake as registerExtAuth().
   *
   * Required scope: 'system:config' (or 'auth:ext:pair')
   *
   * @param {string} token  Bearer JWT
   * @returns {Promise<{nonce: string, mac: string, eid: string, epk: string}>}
   */
  /**
   * FW 1.4 (DEV-560): ext/init and ext/validate answer 409 when 8 apps are
   * paired - said as `too_many_phones`. On 1.3 a 409 is the device busy.
   */
  async #tooManyPhones(e) {
    if (e instanceof HemError && e.status === 409 && fwAtLeast(await this.firmware().catch(() => null), '1.4.0')) {
      throw new HemError('Eight phones are paired, the most the module takes: unpair one first', { code: 'too_many_phones', status: 409, data: e.data });
    }
    throw e;
  }

  async getExtAuthMac(token) {
    token = await this.#auto(token, 'getExtAuthMac');   // DEV-535: none passed - the SDK picks it
    const config = await this.#req('GET', `${this.#baseUrl}/api/system/config`, null, token);
    if (!config.eid) throw new HemError('No eid in device config', { code: 'ext_register_error' });

    const session = await this.#broker.session(config.eid);
    if (!session.epk) throw new HemError('No epk from broker', { code: 'broker_error' });

    const mac = await this.#req('POST', `${this.#baseUrl}/api/auth/ext/mac`, { epk: session.epk }, token);
    return { ...mac, epk: session.epk };
  }

  /**
   * Mobile authenticators paired with this device, as the broker knows them:
   * [{ pid, ... }]. A paired phone also exists in the device's keychain as a
   * key whose description is base64('EXTAID') + pid ('RVhUQUlE' + pid), which
   * is how a UI matches the two lists.
   *
   * Required scope: 'system:config' (or 'auth:ext:pair')
   *
   * @param {string} token  Bearer JWT
   * @returns {Promise<Array<{pid: string, [key: string]: any}>>}
   */
  async listExtAuth(token) {
    token = await this.#auto(token, 'listExtAuth');   // DEV-535: none passed - the SDK picks it
    const mac = await this.getExtAuthMac(token);
    return this.#broker.subscribersList(mac);
  }

  /**
   * Unpair one mobile authenticator on the broker side. The matching keychain
   * entry (description 'RVhUQUlE' + pid) is deleted separately with deleteKey().
   *
   * Required scope: 'system:config' (or 'auth:ext:pair')
   *
   * @param {string} token  Bearer JWT
   * @param {string} pid    Authenticator id from listExtAuth()
   * @returns {Promise<object>}
   */
  async deleteExtAuth(token, pid) {
    token = await this.#auto(token, 'deleteExtAuth');   // DEV-535: none passed - the SDK picks it
    const mac = await this.getExtAuthMac(token);
    return this.#broker.subscribersDelete({ ...mac, pid });
  }

  /**
   * A connection test: the broker pushes eight digits to one paired phone and the
   * Authenticator shows them, so a person can compare the two screens. Nothing is
   * asked of the phone and nothing changes. One test a minute per phone.
   *
   * Required scope: 'system:config' (or 'auth:ext:pair')
   *
   * @param {string} token  Bearer JWT
   * @param {string} pid    Authenticator id from listExtAuth()
   * @param {string} [code] Eight digits; drawn at random when left out
   * @returns {Promise<{code: string, sent: boolean}>}
   */
  async testExtAuth(token, pid, code = null) {
    token = await this.#auto(token, 'testExtAuth');   // DEV-535: none passed - the SDK picks it
    if (code == null) code = String(crypto.getRandomValues(new Uint32Array(1))[0] % 100000000).padStart(8, '0');
    if (!/^[0-9]{8}$/.test(code)) throw new HemError('The test code is eight digits', { code: 'bad_input' });
    const mac = await this.getExtAuthMac(token);
    const r = await this.#broker.subscribersTest({ ...mac, pid, code });
    return { code, sent: Boolean(r?.sent) };
  }

  /**
   * Whether any mobile authenticator is paired with this device. No token
   * needed: the auth challenge carries the device id and the broker answers
   * with a `paired` flag. A login screen uses it to offer the phone first.
   *
   * @returns {Promise<boolean>}
   */
  async hasExtAuth() {
    const challenge = await this.#req('GET', `${this.#baseUrl}/api/auth/token`);
    this.#seeSpk(challenge?.spk);   // DEV-535: a new spk drops the tokens of the old boot
    if (!challenge.eid) throw new HemError('No eid in auth challenge', { code: 'auth_failed' });
    const session = await this.#broker.session(challenge.eid);
    return Boolean(session.paired);
  }

  // -- Key Management ----------------------------------------------------------
  //
  // Field rules (API 1.3): a label is 1..64 printable ASCII characters
  // (0x20..0x7E); a description is a byte field of up to 128 bytes, carried as
  // base64 - the SDK takes and returns it as a Uint8Array (a string is taken as
  // UTF-8 text). The SDK polices neither; the device answers 400 to what will
  // not fit. Every key entry the SDK returns has the same shape, see keyEntry().

  /**
   * Generate a new key inside the HEM from its RNG. The private half, or the
   * secret of a symmetric key, never leaves the device.
   *
   * Required scope: 'keymgmt:gen'
   *
   * @param {string} token
   * @param {string} label  1..64 printable ASCII
   * @param {string} type   'SECP256R1', 'ED25519', 'CURVE25519', 'MLKEM768',
   *                        'MLDSA65', 'SHA2-256', 'SHA1', 'AES256', ... (API key types)
   * @param {object} [opts]
   * @param {Uint8Array|string} [opts.descr]  Description, up to 128 bytes (255 on firmware 1.4)
   * @param {string} [opts.mode]  What the key may do, see KEY_MODES: 'ECDH',
   *   'ExDSA', 'ECDH,ExDSA', 'HPKE', or 'ECDH_RAW' / 'ECDH_RAW,ExDSA' (as
   *   'ECDH', and ecdh() may return this key's raw secret without the device
   *   policy). Only the types that can do more than one thing take one; a mode
   *   that does not fit the type throws `bad_mode`. Firmware 1.4: names in any
   *   order, plus 'DESCR_RO' for any type - the description can never change.
   * @param {boolean} [opts.returnPubkey=false]  Return the public key with the answer
   * @param {number} [opts.nbf]  Firmware 1.4: usable from (unix seconds); fixed for good
   * @param {number} [opts.exp]  Firmware 1.4: usable until; after it only decryption and verification
   * @param {{approvers: string[]}} [opts.policy]  Firmware 1.4: the key signs only with the approval
   *   of one of these paired apps (their kid, 1..8), for one message (DEV-489). Only a key that just
   *   signs. **The list cannot be changed**: when none of these apps stays paired the key never signs
   *   again - give it two or more. The module adds DESCR_RO.
   * @param {object} [opts.attest]  Firmware 1.4 (DEV-536): the attestation of the new key in the same
   *   call - as Attest.prepare()'s request without kid: { nonce, aud, scope, includeMetadata, popArgs }.
   *   Needs only keymgmt:gen. The answer's `attestation` (or `attestationError`: the key is stored anyway)
   * @returns {Promise<KeyEntry>}  The key as stored; `pubkey` only when asked for
   * @throws {HemError} `fw_unsupported` for DESCR_RO, nbf, exp, policy or attest on firmware 1.3
   */
  async createKeyPair(token, label, type, { descr = null, mode = null, returnPubkey = false, nbf = null, exp = null, policy = null, attest = null } = {}) {
    token = await this.#auto(token, 'createKeyPair');   // DEV-535: none passed - the SDK picks it
    const m = checkMode(type, mode);
    const body = { type, label };
    if (descr !== null) body.descr = toB64(asBytes(descr));
    if (m.mode) body.mode = m.mode;
    if (returnPubkey) body.return_pubkey = true;
    const limits = applyKeyLimits('createKeyPair', body, { nbf, exp, policy }, { allowPolicy: true, type, mode: m.mode });
    const att = attestBlock('createKeyPair', attest);
    if (att) body.attest = att;
    if (m.v14 || limits || att) await this.#needs('1.4.0', 'A read-only description, a validity period, a policy or an attestation');
    return keyEntry(await this.#req('POST', `${this.#baseUrl}/api/keymgmt/create`, body, token));
  }

  /**
   * Store someone else's public key. It gets no private half and no `ATT`
   * flag; ECDH, verify, ML-KEM encapsulation and HPKE sealing work against it.
   *
   * Required scope: 'keymgmt:imp'
   *
   * @param {string} token
   * @param {string} label
   * @param {string} type    'SECP256R1/384R1/521R1/256K1', 'CURVE25519', 'CURVE448',
   *                         'ED25519', 'ED448', 'MLKEM512/768/1024', 'MLDSA44/65/87'
   * @param {Uint8Array} pubkey  Exactly the size of the type: SECP* compressed
   *   SEC1 point (33 / 49 / 67 / 33 B), X25519 32, X448 56, Ed25519 32, Ed448 57,
   *   ML-KEM 800 / 1184 / 1568, ML-DSA 1312 / 1952 / 2592
   * @param {object} [opts]
   * @param {Uint8Array|string} [opts.descr]
   * @param {string} [opts.mode]  SECP*: 'ECDH', 'ExDSA' or both; ED25519: 'ECDH'; firmware 1.4 also 'DESCR_RO'
   * @param {number} [opts.nbf]  Firmware 1.4: usable from (unix seconds)
   * @param {number} [opts.exp]  Firmware 1.4: usable until (verification still works after it)
   * @returns {Promise<{kid: string}>}
   */
  async importPublicKey(token, label, type, pubkey, { descr = null, mode = null, nbf = null, exp = null, policy = null } = {}) {
    token = await this.#auto(token, 'importPublicKey');   // DEV-535: none passed - the SDK picks it
    const m = checkMode(type, mode, { importing: true });
    const body = { type, label, pubkey: toB64(pubkey) };
    if (descr !== null) body.descr = toB64(asBytes(descr));
    if (m.mode) body.mode = m.mode;
    const limits = applyKeyLimits('importPublicKey', body, { nbf, exp, policy });   // a policy: invalid_arg, never dropped
    if (m.v14 || limits) await this.#needs('1.4.0', 'A read-only description or a validity period');
    return this.#req('POST', `${this.#baseUrl}/api/keymgmt/import`, body, token);
  }

  /**
   * Derive a new key inside the HEM and store it (no `ATT` flag). The input is
   * either the ECDH secret of the stored private key `kid` and a peer key
   * (`extKid` stored in the HEM, or raw `pubkey`), or - with no peer - the
   * stored HMAC key `kid` itself (SHA2-256/384/512), which builds a key
   * hierarchy from one secret. HKDF-SHA512, info `encedo-derive:v1:<type>`,
   * salt `hkdfSalt`: the same inputs always give the same key, and a host
   * holding the peer's private key computes it too.
   *
   * Required scope: 'keymgmt:derive' (or 'keymgmt:gen')
   *
   * @param {string} token
   * @param {string} label
   * @param {string} type  Target: SECP*, CURVE25519, CURVE448, ED25519, ED448,
   *                       SHA2-*, SHA3-*, SHA1, AES128/192/256 (not ML-KEM / ML-DSA)
   * @param {string} kid   ECDH private key, or the HMAC parent key
   * @param {object} [opts]
   * @param {string} [opts.extKid]  Peer public key stored in the HEM
   * @param {Uint8Array} [opts.pubkey]  Raw peer public key; not with extKid
   * @param {Uint8Array|string} [opts.hkdfSalt]  1..128 bytes
   * @param {Uint8Array|string} [opts.descr]
   * @param {string} [opts.mode]  As createKeyPair. Firmware 1.4: a target with ECDH_RAW is
   *   another key (info `...:raw`, DEV-537) than the same inputs without it gave on 1.3
   * @param {boolean} [opts.returnPubkey=false]
   * @param {number} [opts.nbf]  Firmware 1.4: as createKeyPair (no policy here)
   * @param {number} [opts.exp]  Firmware 1.4: as createKeyPair
   * @param {object} [opts.attest]  Firmware 1.4: as createKeyPair; the token also has the block `op`
   *   (parent, peer, salt, info, kem) - where the key comes from
   * @param {{kid: string, ct: Uint8Array}} [opts.kem]  Firmware 1.4 (DEV-538): hybrid ECDH + ML-KEM-768 -
   *   the IKM is the ECDH secret followed by what the stored ML-KEM-768 key `kid` decapsulates from
   *   `ct` (1088 bytes). The token also needs keymgmt:use:<kem.kid>
   * @returns {Promise<KeyEntry>}
   */
  async deriveKey(token, label, type, kid, opts = {}) {
    const { extKid = null, pubkey = null, hkdfSalt = null, descr = null, mode = null, returnPubkey = false, nbf = null, exp = null, policy = null, attest = null, kem = null } = opts ?? {};
    token = await this.#auto(token, 'deriveKey', label, type, kid, opts);   // DEV-535: none passed - the SDK picks it
    const m = checkMode(type, mode);
    const body = { type, label, kid };
    applyPeerKey(body, { extKid, pubkey }, 'deriveKey');
    if (hkdfSalt !== null) {
      const salt = asBytes(hkdfSalt);
      if (salt.length < 1 || salt.length > LIMITS.hkdfField) {
        throw new HemError(`deriveKey: hkdfSalt is ${salt.length} bytes, must be 1..${LIMITS.hkdfField}`, { code: 'invalid_arg' });
      }
      body.hkdf_salt = toB64(salt);
    }
    if (descr !== null) body.descr = toB64(asBytes(descr));
    if (m.mode) body.mode = m.mode;
    if (returnPubkey) body.return_pubkey = true;
    const limits = applyKeyLimits('deriveKey', body, { nbf, exp, policy });   // a policy: invalid_arg, never dropped
    const att = attestBlock('deriveKey', attest);
    if (att) body.attest = att;
    if (kem !== null) {
      if (!kem || typeof kem.kid !== 'string' || !KID_RE.test(kem.kid) || !(kem.ct instanceof Uint8Array) || kem.ct.length !== 1088) {
        throw new HemError('deriveKey: kem is { kid: <ML-KEM-768 key, 32 hex>, ct: 1088 bytes }', { code: 'invalid_arg' });
      }
      body.kem = { kid: kem.kid, ct: toB64(kem.ct) };
    }
    if (m.v14 || limits || att || kem) await this.#needs('1.4.0', 'A read-only description, a validity period, an attestation or kem');
    return keyEntry(await this.#req('POST', `${this.#baseUrl}/api/keymgmt/derive`, body, token));
  }

  /**
   * Change a key's label, its description, or both; `updated` becomes now. The
   * record is rewritten, so the key moves to the end of the list. What is not
   * given is kept (firmware with DEV-519; before, a missing description was
   * removed). A label cannot be removed. System records (TLS key and
   * certificate, EPA attestation key) are read-only: 409. A paired phone's
   * record takes a new label, but its description cannot change: 409.
   *
   * Firmware 1.4: `enabled` false disables the key and true enables it again
   * (DEV-489) - a disabled key stays, and every use of it is refused (403);
   * list, get, rename and delete still work. A key made with DESCR_RO (or a
   * policy) keeps its description: a new one is 409. System records cannot be
   * disabled: 409.
   *
   * Two forms: `updateKey(token, kid, { label, descr, enabled })`, and the
   * older `updateKey(token, kid, label, descr)`, which works as before.
   *
   * Required scope: 'keymgmt:upd'
   *
   * @param {string} token
   * @param {string} kid
   * @param {{label?: string|null, descr?: Uint8Array|string|null, enabled?: boolean}|string|null} changes
   *   label: the new label (null or absent keeps it); descr: absent keeps it, null / '' / empty bytes
   *   remove it, otherwise the new description; enabled: firmware 1.4. Older form: the label itself.
   * @param {Uint8Array|string|null} [descr]  Older form only: the description, as above
   * @returns {Promise<void>}
   * @throws {HemError} `fw_unsupported` for `enabled` on firmware 1.3
   */
  async updateKey(token, kid, changes, descr = undefined) {
    token = await this.#auto(token, 'updateKey');   // DEV-535: none passed - the SDK picks it
    const options = changes !== null && typeof changes === 'object' && !(changes instanceof Uint8Array);
    if (options && descr !== undefined) {
      throw new HemError('updateKey: with an options object the description goes in it, { descr }', { code: 'invalid_arg' });
    }
    const { label = null, enabled = undefined } = options ? changes : { label: changes };
    const newDescr = options ? ('descr' in changes ? changes.descr : undefined) : descr;
    const body = { kid };
    if (label !== null && label !== undefined) body.label = label;
    if (newDescr !== undefined) {
      const bytes = newDescr === null ? null : asBytes(newDescr);
      body.descr = bytes?.length ? toB64(bytes) : '';      // '' removes it on the device
    }
    if (enabled !== undefined) {
      if (typeof enabled !== 'boolean') throw new HemError('updateKey: enabled is true or false', { code: 'invalid_arg' });
      body.enabled = enabled;
    }
    if (!('label' in body) && !('descr' in body) && !('enabled' in body)) {
      throw new HemError('updateKey: nothing to change - give a label, a description, enabled, or more of them', { code: 'invalid_arg' });
    }
    if ('enabled' in body) await this.#needs('1.4.0', 'Disabling or enabling a key');
    await this.#req('POST', `${this.#baseUrl}/api/keymgmt/update`, body, token);
  }

  /**
   * Why the module refuses to use a key (FW 1.4): a 403 no longer means only a
   * wrong scope, and the answer does not say which (the audit log does,
   * KEY_POLICY). Read from the key itself: disabled, before `nbf`, after `exp`
   * (by this computer's clock; the module goes by its own), or a policy that
   * wants a phone's approval. null when none of them applies - then it is the
   * scope, or, for a key with a policy, a token without that approval.
   *
   * Required scope: as getKeyPublicInfo ('keymgmt:get', 'keymgmt:gen' or 'keymgmt:use:<kid>')
   *
   * @param {string|null|undefined} token
   * @param {string} kid
   * @returns {Promise<{reason: 'disabled'|'not_yet_valid'|'expired'|'approval'|null, key: KeyEntry}>}
   */
  async whyRefused(token, kid) {
    const key = await this.getKeyPublicInfo(token, kid);
    const now = Math.floor(Date.now() / 1000);
    const reason = !key.enabled ? 'disabled'
      : key.nbf !== null && now < key.nbf ? 'not_yet_valid'
      : key.exp !== null && now >= key.exp ? 'expired'
      : key.policy ? 'approval' : null;
    return { reason, key };
  }

  /**
   * One key's metadata and public part (`GET /api/keymgmt/get/<kid>`). No
   * private material ever comes back: an asymmetric key gives its public key,
   * a stored private-key DER (TLS key, EPA attestation key) its public point,
   * a certificate record its DER, a symmetric key metadata only.
   *
   * Required scope: 'keymgmt:get', 'keymgmt:gen' or 'keymgmt:use:<kid>'
   *
   * @param {string} token
   * @param {string} kid
   * @returns {Promise<KeyEntry>}  With `der` (Uint8Array) for a certificate record
   */
  async getKeyPublicInfo(token, kid) {
    token = await this.#auto(token, 'getKeyPublicInfo', kid);   // DEV-535: none passed - the SDK picks it
    checkKid('getKeyPublicInfo', kid);
    const data = await this.#req('GET', `${this.#baseUrl}/api/keymgmt/get/${kid}`, null, token);
    return keyEntry({ ...data, kid });
  }

  /**
   * One page of the key repository, in storage order (a changed key moves to
   * the end). The device gives at most 15 entries a page, and fewer when it
   * includes public keys (a page ends after 3 PQC keys); the next page starts
   * at `offset + listed`, until that reaches `total`. Records that fail their
   * CRC take a slot (`invalid`) but are not in `list`.
   *
   * Required scope: 'keymgmt:list'
   *
   * @param {string} token
   * @param {object} [opts]
   * @param {number} [opts.offset=0]
   * @param {number} [opts.limit=15]  The device caps it at 15
   * @param {boolean} [opts.returnPubkey=false]  Add public keys - only on a device
   *   personalised with the `pubkey_in_list` policy, ignored without it
   * @returns {Promise<{list: KeyEntry[], total: number, listed: number, deleted: number, invalid: number, offset: number}>}
   */
  async listKeys(token, { offset = 0, limit = 15, returnPubkey = false } = {}) {
    token = await this.#auto(token, 'listKeys');   // DEV-535: none passed - the SDK picks it
    const data = await this.#req('GET',
      `${this.#baseUrl}/api/keymgmt/list/${offset}/${limit}${returnPubkey ? '/pubkey' : ''}`, null, token);
    return keyPage(data, offset);
  }

  /**
   * Keys whose description matches a byte pattern, with optional filters. The
   * page rules are those of listKeys(), except that `total` counts every
   * record, not the matches: read on from `offset + listed` until a page comes
   * back empty.
   *
   * Without a token the device answers only a prefix search of at least 6
   * bytes, and only when `allow_keysearch` is on; public keys are then left out.
   *
   * Required scope: one of 'keymgmt:search', 'keymgmt:list', 'auth:ext:pair'
   *
   * @param {string|null} token  null for an anonymous search
   * @param {Uint8Array|string} pattern  1..128 bytes; a string is UTF-8
   * @param {object} [opts]
   * @param {'prefix'|'suffix'|'contains'} [opts.match='prefix']
   * @param {number} [opts.offset=0]  Matches to skip
   * @param {number} [opts.limit=15]
   * @param {string} [opts.type]  Only keys of this type, e.g. 'ED25519'
   * @param {string} [opts.mode]  Only keys with these flags: 'ECDH', 'ExDSA', 'ECDH,ExDSA', 'HPKE',
   *   'ECDH_RAW', 'ECDH_RAW,ExDSA'. Every flag named must be set: 'ECDH' lists the ECDH_RAW keys too,
   *   'ECDH_RAW' only them
   * @param {boolean} [opts.returnPubkey=false]  Add public keys (`pubkey_in_search` policy)
   * @returns {Promise<{list: KeyEntry[], total: number, listed: number, deleted: number, invalid: number, offset: number}>}
   */
  async searchKeys(token, pattern, { match = 'prefix', offset = 0, limit = 15, type = null, mode = null, returnPubkey = false } = {}) {
    token = await this.#auto(token, 'searchKeys');   // DEV-535: none passed - the SDK picks it
    const b64 = toB64(asBytes(pattern));
    const descr = match === 'prefix' ? '^' + b64 : match === 'suffix' ? b64 + '$' : b64;
    const body = { descr, offset, limit };
    if (type) body.type = type;
    if (mode) body.mode = mode;
    if (returnPubkey) body.return_pubkey = true;
    const data = await this.#req('POST', `${this.#baseUrl}/api/keymgmt/search`, body, token);
    return keyPage(data, offset);
  }

  /**
   * Every key listKeys() would page through, one at a time, so no caller
   * writes the paging loop (and stops at the first 15). Pages run on `listed`
   * until `offset` reaches `total`. A page that lists nothing ends the walk
   * too, so a device that answered short can not spin it forever.
   *
   *   for await (const k of hem.listKeysAll(token)) ...
   *   const all = await Array.fromAsync(hem.listKeysAll(token))
   *
   * Required scope: 'keymgmt:list'
   *
   * @param {string} token
   * @param {object} [opts]
   * @param {boolean} [opts.returnPubkey=false]  As listKeys
   * @returns {AsyncGenerator<KeyEntry>}
   */
  async *listKeysAll(token, { returnPubkey = false } = {}) {
    token = await this.#auto(token, 'listKeysAll');   // DEV-535: none passed - the SDK picks it
    let offset = 0;
    for (;;) {
      const page = await this.listKeys(token, { offset, limit: LIMITS.pageSize, returnPubkey });
      yield* page.list;
      if (page.listed <= 0) return;
      offset += page.listed;
      if (offset >= page.total || offset > 0xffff) return;
    }
  }

  /**
   * Every key searchKeys() would find, one at a time, across pages. A search
   * page can end early (after 3 PQC keys with public keys) and its `total`
   * counts every record, not the matches, so the walk goes on from
   * `offset + listed` until a page comes back empty - the device's rule, at
   * the price of one request that finds nothing.
   *
   * Required scope: as searchKeys
   *
   * @param {string|null} token
   * @param {Uint8Array|string} pattern
   * @param {object} [opts]  match, type, mode, returnPubkey - as searchKeys (no offset / limit)
   * @returns {AsyncGenerator<KeyEntry>}
   */
  async *searchKeysAll(token, pattern, { match = 'prefix', type = null, mode = null, returnPubkey = false } = {}) {
    token = await this.#auto(token, 'searchKeysAll');   // DEV-535: none passed - the SDK picks it
    let offset = 0;
    for (;;) {
      const page = await this.searchKeys(token, pattern, { match, offset, limit: LIMITS.pageSize, type, mode, returnPubkey });
      yield* page.list;
      if (page.listed <= 0) return;
      offset += page.listed;
      if (offset > 0xffff) return;
    }
  }

  /**
   * Delete a key - any record, the TLS key and certificate and a paired
   * phone's key (which unpairs it) included.
   *
   * Required scope: 'keymgmt:del'
   *
   * @param {string} token
   * @param {string} kid
   * @returns {Promise<void>}
   */
  async deleteKey(token, kid) {
    token = await this.#auto(token, 'deleteKey');   // DEV-535: none passed - the SDK picks it
    checkKid('deleteKey', kid);
    await this.#req('DELETE', `${this.#baseUrl}/api/keymgmt/delete/${kid}`, null, token);
  }

  // -- Cryptography ------------------------------------------------------------
  //
  // Every /api/crypto/* call needs a token with 'keymgmt:use:<KID>' for the key
  // it names (both keys for X-Wing and HPKE with an ext_kid: one token with a
  // scope array, see authorizePassword), and TLS. Data in and out is bytes;
  // a string argument is taken as UTF-8. `msg` is at most 2048 bytes.

  /**
   * Sign with an ECDSA (NIST, secp256k1) or EdDSA (Ed25519, Ed448) key in the HEM.
   * ECDSA comes back as raw r ‖ s (64 / 96 / 132 bytes, as JWS and WebCrypto
   * take it), Ed25519 64 bytes, Ed448 114 bytes.
   *
   * Required scope: 'keymgmt:use:<KID>'
   *
   * @param {string} token
   * @param {string} kid
   * @param {Uint8Array|string} data  The message, 1..2048 bytes; for `ECDSA` the digest (20..64 B)
   * @param {object} [opts]
   * @param {string} [opts.alg='Ed25519']  'SHA256WithECDSA', 'SHA384WithECDSA', 'SHA512WithECDSA',
   *   'ECDSA' (prehashed), 'Ed25519', 'Ed25519ph', 'Ed25519ctx', 'Ed448', 'Ed448ph' - fitting the key's curve
   * @param {Uint8Array|string} [opts.ctx]  RFC 8032 context, 1..255 bytes; required for Ed25519ctx
   * @param {boolean} [opts.det=false]  Deterministic ECDSA (RFC 6979): same key and
   *   message, same signature, no dependence on the RNG
   * @returns {Promise<Uint8Array>}
   */
  async exdsaSign(token, kid, data, opts) {
    token = await this.#auto(token, 'exdsaSign', kid);   // DEV-535: none passed - the SDK picks it
    const { alg = 'Ed25519', ctx = null, det = false } = optsArg('exdsaSign', arguments, 3);
    const msg = asBytes(data);
    checkMsgSize('exdsaSign', msg);
    const body = { kid, alg, msg: toB64(msg) };
    if (ctx !== null) body.ctx = toB64(checkLen('exdsaSign', 'ctx', asBytes(ctx), LIMITS.sigCtx));
    if (det) body.det = true;
    const ret = await this.#req('POST', `${this.#baseUrl}/api/crypto/exdsa/sign`, body, token);
    if (!ret.sign) throw new HemError('No sign in exdsa/sign response', { code: 'sign_error' });
    return fromB64(ret.sign);
  }

  /**
   * Verify an EdDSA/ECDSA signature with a key in the HEM (a key pair or an
   * imported public key). The device answers 200 for every well-formed
   * request and puts the result in the body: this resolves to that result.
   * Any other status (unknown key, wrong curve for `alg`, bad length) throws.
   *
   * Required scope: 'keymgmt:use:<KID>'
   *
   * @param {string} token
   * @param {string} kid
   * @param {Uint8Array|string} data  As signed
   * @param {Uint8Array} sig          ECDSA r ‖ s (exactly twice the curve size), EdDSA raw
   * @param {object} [opts]
   * @param {string} [opts.alg='Ed25519']  As exdsaSign
   * @param {Uint8Array|string} [opts.ctx]  As signed
   * @returns {Promise<boolean>}  true: the signature is valid; false: it is not
   */
  async exdsaVerify(token, kid, data, sig, opts) {
    token = await this.#auto(token, 'exdsaVerify', kid);   // DEV-535: none passed - the SDK picks it
    const { alg = 'Ed25519', ctx = null } = optsArg('exdsaVerify', arguments, 4);
    const msg = asBytes(data);
    checkMsgSize('exdsaVerify', msg);
    const body = { kid, alg, msg: toB64(msg), sign: toB64(sig) };
    if (ctx !== null) body.ctx = toB64(checkLen('exdsaVerify', 'ctx', asBytes(ctx), LIMITS.sigCtx));
    const ret = await this.#req('POST', `${this.#baseUrl}/api/crypto/exdsa/verify`, body, token);
    return ret?.verified === true;
  }

  /**
   * ECDH between a private key in the HEM and a peer public key: a key stored
   * in the HEM (`extKid`) or raw bytes (`pubkey`: SECP* compressed point
   * 33 / 49 / 67 B, X25519 32, X448 56). The peer is named the way deriveKey,
   * hmacHash and the cipher calls name it; unlike theirs it is required here.
   * An Ed25519 key with ECDH works as X25519. The key's own public key is a
   * legal peer (a self-ECDH).
   *
   * Without `alg` the raw secret comes back, as long as the curve (X25519 /
   * P-256 / secp256k1 32 B, P-384 48, P-521 66, X448 56) - and only on a
   * device personalised with the `raw_ecdh_enabled` policy or for a key of
   * mode 'ECDH_RAW' (else 403). `alg`
   * 'SHA2-256' ... 'SHA3-512' returns its digest; 'HKDF-SHA2-256/384/512'
   * runs HKDF over it with `hkdfSalt`, `hkdfCtx` (info) and `hkdfLen`; the
   * three are not sent with any other `alg`.
   *
   * Required scope: 'keymgmt:use:<KID>' (of `kid` alone: a stored peer
   * `extKid` needs no scope of its own - API reference, common rules)
   *
   * @param {string} token
   * @param {string} kid
   * @param {object} opts
   * @param {string} [opts.extKid]      The peer, stored in the HEM
   * @param {Uint8Array} [opts.pubkey]  The peer, raw key bytes; exactly one of the two
   * @param {string} [opts.alg]
   * @param {Uint8Array|string} [opts.hkdfSalt]  1..128 bytes (HKDF-* only)
   * @param {Uint8Array|string} [opts.hkdfCtx]   1..128 bytes, not 'encedo-...' (HKDF-* only)
   * @param {number} [opts.hkdfLen]  16..128; default the hash size (HKDF-* only)
   * @returns {Promise<Uint8Array>}
   */
  async ecdh(token, kid, opts) {
    token = await this.#auto(token, 'ecdh', kid);   // DEV-535: none passed - the SDK picks it
    const { extKid = null, pubkey = null, alg = null, hkdfSalt = null, hkdfCtx = null, hkdfLen = null } = optsArg('ecdh', arguments, 2);
    const body = { kid };
    applyPeerKey(body, { extKid, pubkey }, 'ecdh', { required: true });
    if (alg) body.alg = alg;
    if (alg?.startsWith('HKDF-')) {
      applyHkdf(body, { hkdfSalt, hkdfCtx }, 'ecdh');
      if (hkdfLen !== null) {
        checkHkdfLen('ecdh', hkdfLen);
        body.hkdf_len = hkdfLen;
      }
    }
    const ret = await this.#req('POST', `${this.#baseUrl}/api/crypto/ecdh`, body, token);
    if (!ret.ecdh) throw new HemError('No ecdh in response', { code: 'ecdh_error' });
    return fromB64(ret.ecdh);
  }

  /**
   * One ECDH, several HKDF outputs (1..8): each item its own salt, context
   * and length, all with the hash of `alg`. The shared secret itself never
   * leaves the device - the way to get, say, an encryption key and a MAC key
   * from one agreement. Each item is a separate HKDF over the same secret,
   * not one expansion cut into pieces.
   *
   * Required scope: as ecdh()
   *
   * @param {string} token
   * @param {string} kid
   * @param {object} opts
   * @param {string} [opts.extKid]      As ecdh()
   * @param {Uint8Array} [opts.pubkey]  As ecdh(); exactly one of the two
   * @param {'HKDF-SHA2-256'|'HKDF-SHA2-384'|'HKDF-SHA2-512'} [opts.alg='HKDF-SHA2-256']
   * @param {Array<{hkdfSalt?: Uint8Array|string, hkdfCtx?: Uint8Array|string, hkdfLen?: number}>} opts.items  1..8
   * @returns {Promise<Uint8Array[]>}  In the order of `items`
   */
  async ecdhHkdf(token, kid, opts) {
    token = await this.#auto(token, 'ecdhHkdf', kid);   // DEV-535: none passed - the SDK picks it
    const { extKid = null, pubkey = null, alg = 'HKDF-SHA2-256', items = null } = optsArg('ecdhHkdf', arguments, 2);
    if (typeof alg !== 'string' || !alg.startsWith('HKDF-')) {
      throw new HemError(`ecdhHkdf: alg is HKDF-SHA2-256 / -384 / -512, not ${alg}`, { code: 'invalid_arg' });
    }
    if (!Array.isArray(items) || items.length < 1 || items.length > LIMITS.hkdfItems) {
      throw new HemError(`ecdhHkdf: items is an array of 1..${LIMITS.hkdfItems}`, { code: 'invalid_arg' });
    }
    const body = { kid, alg };
    applyPeerKey(body, { extKid, pubkey }, 'ecdhHkdf', { required: true });
    body.hkdf_args = items.map(({ hkdfSalt = null, hkdfCtx = null, hkdfLen = null } = {}) => {
      const item = {};
      applyHkdf(item, { hkdfSalt, hkdfCtx }, 'ecdhHkdf');
      if (hkdfLen !== null) {
        checkHkdfLen('ecdhHkdf', hkdfLen);
        item.hkdf_len = hkdfLen;
      }
      return item;
    });
    const ret = await this.#req('POST', `${this.#baseUrl}/api/crypto/ecdh`, body, token);
    if (!Array.isArray(ret.hkdf)) throw new HemError('No hkdf in response', { code: 'ecdh_error' });
    return ret.hkdf.map(fromB64);
  }

  /**
   * HMAC over data with a key in the HEM: a stored HMAC key (the hash is the
   * key's), or - with `extKid` / `pubkey` - the ECDH secret of the private key
   * `kid` and that peer, so pointing at `kid`'s own public key gives a MAC key
   * that never exists outside the device. The peer modes need `alg`.
   *
   * Required scope: 'keymgmt:use:<KID>'
   *
   * @param {string} token
   * @param {string} kid
   * @param {Uint8Array|string} data  1..2048 bytes
   * @param {object} [opts]
   * @param {string} [opts.alg]  'SHA2-256' ... 'SHA3-512'; required with a peer. Firmware 1.4
   *   (DEV-497): 'KMAC128' / 'KMAC256' (NIST SP 800-185) with a stored SHA3-* key or an ECDH peer
   * @param {string} [opts.extKid]      Peer public key stored in the HEM
   * @param {Uint8Array} [opts.pubkey]  Raw peer public key; not with extKid
   * @param {Uint8Array|string} [opts.customization]  KMAC only: 1..128 bytes
   * @param {number} [opts.len]  KMAC only: 16..64 bytes of output (default 32 for KMAC128, 64 for KMAC256)
   * @returns {Promise<Uint8Array>}  32 / 48 / 64 bytes (KMAC: len)
   */
  async hmacHash(token, kid, data, opts) {
    token = await this.#auto(token, 'hmacHash', kid);   // DEV-535: none passed - the SDK picks it
    const { alg = null, extKid = null, pubkey = null, customization = null, len = null } = optsArg('hmacHash', arguments, 3);
    const bytes = asBytes(data);
    checkMsgSize('hmacHash', bytes);
    const body = { kid, msg: toB64(bytes) };
    if (alg !== null) body.alg = alg;
    applyPeerKey(body, { extKid, pubkey }, 'hmacHash');
    if (applyKmac('hmacHash', body, alg, { customization, len })) await this.#needs('1.4.0', 'KMAC');
    const ret = await this.#req('POST', `${this.#baseUrl}/api/crypto/hmac/hash`, body, token);
    if (!ret.mac) throw new HemError('No mac in hmac/hash response', { code: 'hmac_error' });
    return fromB64(ret.mac);
  }

  /**
   * Verify an HMAC on the HEM. Resolves to the device's `verified`: false for
   * a wrong MAC, and also when the key or peer cannot make one - the
   * comparison happens inside the device, so the caller never has to write a
   * constant-time compare. Any status other than 200 throws.
   *
   * `opts` must match the hmacHash call that produced the MAC.
   *
   * Required scope: 'keymgmt:use:<KID>'
   *
   * @param {string} token
   * @param {string} kid
   * @param {Uint8Array|string} data
   * @param {Uint8Array} mac
   * @param {object} [opts]  alg, extKid / pubkey, customization (KMAC), as hmacHash; no len -
   *   the length of `mac` is used
   * @returns {Promise<boolean>}  true: the MAC matches. Firmware 1.4: a key the module refuses
   *   to use (disabled, before nbf) throws 403 instead of answering false
   */
  async hmacVerify(token, kid, data, mac, opts) {
    token = await this.#auto(token, 'hmacVerify', kid);   // DEV-535: none passed - the SDK picks it
    const { alg = null, extKid = null, pubkey = null, customization = null, len = null } = optsArg('hmacVerify', arguments, 4);
    if (len !== null) throw new HemError('hmacVerify: no len - the length of mac is used', { code: 'invalid_arg' });
    const bytes = asBytes(data);
    checkMsgSize('hmacVerify', bytes);
    const body = { kid, msg: toB64(bytes), mac: toB64(mac) };
    if (alg !== null) body.alg = alg;
    applyPeerKey(body, { extKid, pubkey }, 'hmacVerify');
    if (applyKmac('hmacVerify', body, alg, { customization })) await this.#needs('1.4.0', 'KMAC');
    const ret = await this.#req('POST', `${this.#baseUrl}/api/crypto/hmac/verify`, body, token);
    return ret?.verified === true;
  }

  /**
   * Encrypt with a symmetric key in the HEM, or - with `extKid` / `pubkey` -
   * with a key derived by HKDF from the ECDH secret of the private key `kid`
   * and that peer. The device makes the IV; GCM and ChaCha20-Poly1305 add a
   * 16-byte tag. All of it is needed to decrypt.
   *
   * Required scope: 'keymgmt:use:<KID>'
   *
   * @param {string} token
   * @param {string} kid
   * @param {Uint8Array|string} data  1..2048 bytes
   * @param {string} alg  'AES128-CBC' ... 'AES256-GCM' or 'CHACHA20-POLY1305' (a 256-bit
   *   key: an AES256 key in the HEM). No ECB. With a stored key the size must be the key's - an
   *   AES256 key takes AES256-* only (firmware DEV-519: a smaller size is 400, it used the key cut short).
   * @param {object} [opts]
   * @param {string} [opts.extKid]      Peer public key stored in the HEM
   * @param {Uint8Array} [opts.pubkey]  Raw peer public key; not with extKid
   * @param {Uint8Array|string} [opts.hkdfCtx]   HKDF context (info), 1..128 bytes; peer modes only
   * @param {Uint8Array|string} [opts.hkdfSalt]  HKDF salt, 1..128 bytes; peer modes only
   * @param {Uint8Array|string} [opts.aad]  1..256 bytes (a string as UTF-8); GCM and ChaCha20-Poly1305
   * @returns {Promise<{ciphertext: Uint8Array, iv: Uint8Array, tag: Uint8Array|null}>}
   */
  async cipherEncrypt(token, kid, data, alg, opts = {}) {
    token = await this.#auto(token, 'cipherEncrypt', kid);   // DEV-535: none passed - the SDK picks it
    const bytes = asBytes(data);
    checkMsgSize('cipherEncrypt', bytes);
    const body = { kid, msg: toB64(bytes), alg };
    applyPeerKey(body, opts, 'cipherEncrypt');
    applyHkdf(body, opts, 'cipherEncrypt');
    if (opts.aad) body.aad = toB64(checkLen('cipherEncrypt', 'aad', asBytes(opts.aad), LIMITS.aad));
    const ret = await this.#req('POST', `${this.#baseUrl}/api/crypto/cipher/encrypt`, body, token);
    if (!ret.ciphertext) throw new HemError('No ciphertext in encrypt response', { code: 'cipher_error' });
    return {
      ciphertext: fromB64(ret.ciphertext),
      iv: fromB64(ret.iv),
      tag: b64OrNull(ret.tag),
    };
  }

  /**
   * Decrypt what cipherEncrypt (or any standard implementation with the same
   * key) made. Pass back its `iv` and `tag`, and the same peer key, HKDF
   * fields and aad. A failed GCM / ChaCha20 tag or a bad CBC padding is 406.
   *
   * Required scope: 'keymgmt:use:<KID>'
   *
   * @param {string} token
   * @param {string} kid
   * @param {Uint8Array} ciphertext  1..2064 bytes
   * @param {string} alg
   * @param {object} opts  As cipherEncrypt, plus:
   * @param {Uint8Array} opts.iv     CBC 16 B, GCM 12 B (16 B before firmware 1.3), ChaCha20 12 B
   * @param {Uint8Array} [opts.tag]  GCM, ChaCha20-Poly1305: 16 B
   * @returns {Promise<Uint8Array>}
   */
  async cipherDecrypt(token, kid, ciphertext, alg, opts = {}) {
    token = await this.#auto(token, 'cipherDecrypt', kid);   // DEV-535: none passed - the SDK picks it
    const body = { kid, msg: toB64(checkLen('cipherDecrypt', 'ciphertext', ciphertext, LIMITS.cryptoCt)), alg };
    applyPeerKey(body, opts, 'cipherDecrypt');
    applyHkdf(body, opts, 'cipherDecrypt');
    if (opts.iv) body.iv = toB64(opts.iv);
    if (opts.tag) body.tag = toB64(opts.tag);
    if (opts.aad) body.aad = toB64(checkLen('cipherDecrypt', 'aad', asBytes(opts.aad), LIMITS.aad));
    const ret = await this.#req('POST', `${this.#baseUrl}/api/crypto/cipher/decrypt`, body, token);
    if (typeof ret.plaintext !== 'string') throw new HemError('No plaintext in decrypt response', { code: 'cipher_error' });
    return fromB64(ret.plaintext);
  }

  /**
   * AES key wrap (RFC 3394) of key material, deterministic: n bytes in, n + 8
   * out. The KEK is an AES key in the HEM, or - with `extKid` / `pubkey` - an
   * HKDF of the ECDH secret with that peer.
   *
   * Required scope: 'keymgmt:use:<KID>'
   *
   * @param {string} token
   * @param {string} kid
   * @param {Uint8Array} data  16..2048 bytes, a multiple of 8
   * @param {object} [opts]
   * @param {string} [opts.alg='AES256']  'AES128' | 'AES192' | 'AES256': KEK size; with a stored key it must be
   *   the key's (firmware DEV-519: 400). Firmware 1.4 (DEV-487): 'AES128-KWP' / 'AES192-KWP' /
   *   'AES256-KWP' - RFC 5649 with padding, `data` of any length 1..2048 bytes, no iv
   * @param {Uint8Array} [opts.iv]  8 bytes; default the RFC 3394 IV
   * @param {string} [opts.extKid]
   * @param {Uint8Array} [opts.pubkey]
   * @param {Uint8Array|string} [opts.hkdfCtx]
   * @param {Uint8Array|string} [opts.hkdfSalt]
   * @returns {Promise<Uint8Array>}
   */
  async cipherWrap(token, kid, data, opts = {}) {
    token = await this.#auto(token, 'cipherWrap', kid);   // DEV-535: none passed - the SDK picks it
    checkMsgSize('cipherWrap', data);
    const body = { kid, msg: toB64(data) };
    if (opts.alg) body.alg = opts.alg;
    if (await this.#kwp('cipherWrap', opts)) checkLen('cipherWrap', 'data', data, LIMITS.cryptoMsg);
    applyPeerKey(body, opts, 'cipherWrap');
    applyHkdf(body, opts, 'cipherWrap');
    if (opts.iv) body.iv = toB64(opts.iv);
    const ret = await this.#req('POST', `${this.#baseUrl}/api/crypto/cipher/wrap`, body, token);
    if (!ret.wrapped) throw new HemError('No wrapped in wrap response', { code: 'cipher_error' });
    return fromB64(ret.wrapped);
  }

  /**
   * Unwrap what cipherWrap made. Every option must match the wrap: a
   * different context derives a different KEK and the unwrap fails (406).
   *
   * Required scope: 'keymgmt:use:<KID>'
   *
   * @param {string} token
   * @param {string} kid
   * @param {Uint8Array} wrapped  24..2064 bytes, a multiple of 8
   * @param {object} [opts]  As cipherWrap
   * @returns {Promise<Uint8Array>}
   */
  async cipherUnwrap(token, kid, wrapped, opts = {}) {
    token = await this.#auto(token, 'cipherUnwrap', kid);   // DEV-535: none passed - the SDK picks it
    const body = { kid, msg: toB64(checkLen('cipherUnwrap', 'wrapped', wrapped, LIMITS.cryptoCt)) };
    if (opts.alg) body.alg = opts.alg;
    if (await this.#kwp('cipherUnwrap', opts)) checkLen('cipherUnwrap', 'wrapped', wrapped, LIMITS.cryptoCt, 16);   // KWP: at least 16 bytes
    applyPeerKey(body, opts, 'cipherUnwrap');
    applyHkdf(body, opts, 'cipherUnwrap');
    if (opts.iv) body.iv = toB64(opts.iv);
    const ret = await this.#req('POST', `${this.#baseUrl}/api/crypto/cipher/unwrap`, body, token);
    if (!ret.unwrapped) throw new HemError('No unwrapped in unwrap response', { code: 'cipher_error' });
    return fromB64(ret.unwrapped);
  }

  /** FW 1.4: an AES-KWP alg needs firmware 1.4 and takes no iv. Returns whether it is KWP. */
  async #kwp(op, opts) {
    if (!KWP_ALGS.includes(opts.alg)) return false;
    if (opts.iv) throw new HemError(`${op}: KWP takes no iv`, { code: 'invalid_arg' });
    await this.#needs('1.4.0', 'AES-KWP');
    return true;
  }

  /**
   * AES-CMAC or AES-GMAC with a key in the HEM (firmware 1.4, DEV-492): a
   * stored AES key, or - with `extKid` / `pubkey` - a key derived by HKDF
   * from the ECDH secret of the private key `kid` and that peer (info
   * `encedo-mac:v1:aes<bits>-<cmac|gmac>:` + hkdfCtx). GMAC draws its IV on
   * the device and returns it; macVerify() needs it back.
   *
   * Required scope: 'keymgmt:use:<KID>'
   *
   * @param {string} token
   * @param {string} kid
   * @param {Uint8Array|string} data  1..2048 bytes
   * @param {string} alg  'AES128-CMAC' ... 'AES256-GMAC'; the size of the stored key
   * @param {object} [opts]  extKid / pubkey, hkdfCtx, hkdfSalt (1..128 bytes, peer modes)
   * @returns {Promise<{mac: Uint8Array, iv: Uint8Array|null}>}  16-byte tag; GMAC also its 12-byte IV
   */
  async mac(token, kid, data, alg, opts = {}) {
    token = await this.#auto(token, 'mac', kid);   // DEV-535: none passed - the SDK picks it
    const body = macBody('mac', kid, data, alg, opts);
    await this.#needs('1.4.0', 'crypto/mac');
    const ret = await this.#req('POST', `${this.#baseUrl}/api/crypto/mac`, body, token);
    if (!ret?.mac) throw new HemError('No mac in the answer', { code: 'mac_error' });
    return { mac: fromB64(ret.mac), iv: b64OrNull(ret.iv) };
  }

  /**
   * Verify an AES-CMAC / AES-GMAC tag in the HEM (firmware 1.4). Resolves to
   * the device's `verified`; a GMAC needs the IV mac() returned.
   *
   * Required scope: 'keymgmt:use:<KID>'
   *
   * @param {string} token
   * @param {string} kid
   * @param {Uint8Array|string} data
   * @param {Uint8Array} tag  16 bytes
   * @param {string} alg
   * @param {object} [opts]  iv (12 bytes, GMAC: required), extKid / pubkey, hkdfCtx, hkdfSalt - as mac()
   * @returns {Promise<boolean>}
   */
  async macVerify(token, kid, data, tag, alg, opts = {}) {
    token = await this.#auto(token, 'macVerify', kid);   // DEV-535: none passed - the SDK picks it
    const body = macBody('macVerify', kid, data, alg, opts);
    body.mac = toB64(checkLen('macVerify', 'tag', tag, 16, 16));
    if (alg.endsWith('-GMAC')) {
      if (!(opts.iv instanceof Uint8Array)) throw new HemError('macVerify: a GMAC needs the iv mac() returned', { code: 'invalid_arg' });
      body.iv = toB64(checkLen('macVerify', 'iv', opts.iv, 12, 12));
    } else if (opts.iv) {
      throw new HemError('macVerify: an iv is for GMAC', { code: 'invalid_arg' });
    }
    await this.#needs('1.4.0', 'crypto/mac');
    const ret = await this.#req('POST', `${this.#baseUrl}/api/crypto/mac`, body, token);
    return ret?.verified === true;
  }

  /**
   * ML-KEM encapsulation to a key in the HEM - one made there, or (to
   * encrypt for someone else) an imported public key.
   *
   * Required scope: 'keymgmt:use:<KID>'
   *
   * @param {string} token
   * @param {string} kid
   * @returns {Promise<{alg: string, ss: Uint8Array, ct: Uint8Array}>}
   *          ss: 32-byte shared secret; ct: 768 / 1088 / 1568 bytes for the peer
   */
  async mlkemEncaps(token, kid) {
    token = await this.#auto(token, 'mlkemEncaps', kid);   // DEV-535: none passed - the SDK picks it
    const ret = await this.#req('POST', `${this.#baseUrl}/api/crypto/pqc/mlkem/encaps`, { kid }, token);
    if (!ret.ss || !ret.ct) throw new HemError('Missing ss/ct in mlkem/encaps response', { code: 'pqc_error' });
    return { alg: ret.alg, ss: fromB64(ret.ss), ct: fromB64(ret.ct) };
  }

  /**
   * ML-KEM decapsulation with a key made in the HEM (not an HPKE-only one).
   * A ciphertext of the right size but wrong content gives an unrelated
   * secret, not an error (FIPS 203 implicit rejection).
   *
   * Required scope: 'keymgmt:use:<KID>'
   *
   * @param {string} token
   * @param {string} kid
   * @param {Uint8Array} ct
   * @returns {Promise<Uint8Array>}  32-byte shared secret
   */
  async mlkemDecaps(token, kid, ct) {
    token = await this.#auto(token, 'mlkemDecaps', kid);   // DEV-535: none passed - the SDK picks it
    const ret = await this.#req('POST', `${this.#baseUrl}/api/crypto/pqc/mlkem/decaps`, { kid, ct: toB64(ct) }, token);
    if (!ret.ss) throw new HemError('No ss in mlkem/decaps response', { code: 'pqc_error' });
    return fromB64(ret.ss);
  }

  /**
   * ML-DSA signature (FIPS 204) with a key made in the HEM: 2420 / 3309 /
   * 4627 bytes for ML-DSA-44 / 65 / 87. The signing engine is serialised; a
   * caller may wait up to 30 s for it.
   *
   * `mode`: 'ML-DSA' (default) signs the message; 'HashML-DSA-SHA256/384/512'
   * signs a digest the caller made (32 / 48 / 64 B); 'ML-DSA-mu' signs the
   * 64-byte μ the caller computed (no ctx) - an ordinary ML-DSA signature of
   * a message too long to send (over 2 KB).
   *
   * Required scope: 'keymgmt:use:<KID>'
   *
   * @param {string} token
   * @param {string} kid
   * @param {Uint8Array|string} data  Message, digest or μ, per `mode`
   * @param {object} [opts]
   * @param {Uint8Array|string} [opts.ctx]  FIPS 204 context, 1..255 bytes
   * @param {string} [opts.mode]
   * @returns {Promise<Uint8Array>}
   */
  async mldsaSign(token, kid, data, { ctx = null, mode = null } = {}) {
    token = await this.#auto(token, 'mldsaSign', kid);   // DEV-535: none passed - the SDK picks it
    const body = { kid, msg: toB64(checkLen('mldsaSign', 'data', asBytes(data), LIMITS.cryptoMsg)) };
    if (ctx !== null) body.ctx = toB64(checkLen('mldsaSign', 'ctx', asBytes(ctx), LIMITS.sigCtx));
    if (mode) body.mode = mode;
    const ret = await this.#req('POST', `${this.#baseUrl}/api/crypto/pqc/mldsa/sign`, body, token);
    if (!ret.sign) throw new HemError('No sign in mldsa/sign response', { code: 'pqc_error' });
    return fromB64(ret.sign);
  }

  /**
   * ML-DSA verification on the HEM, with a key pair or an imported public key
   * (signatures made elsewhere, e.g. OpenSSL 3.5). Resolves to the device's
   * `verified` (false also when the signature has the wrong size, or the
   * engine stayed busy for 30 s); any status other than 200 throws. The JSON
   * body limit leaves about 780 bytes of message next to an ML-DSA-87 signature.
   *
   * Required scope: 'keymgmt:use:<KID>'
   *
   * @param {string} token
   * @param {string} kid
   * @param {Uint8Array|string} data  As signed
   * @param {Uint8Array} sign
   * @param {object} [opts]  ctx / mode, as signed
   * @returns {Promise<boolean>}  true: the signature is valid
   */
  async mldsaVerify(token, kid, data, sign, { ctx = null, mode = null } = {}) {
    token = await this.#auto(token, 'mldsaVerify', kid);   // DEV-535: none passed - the SDK picks it
    const body = { kid, msg: toB64(checkLen('mldsaVerify', 'data', asBytes(data), LIMITS.cryptoMsg)), sign: toB64(sign) };
    if (ctx !== null) body.ctx = toB64(checkLen('mldsaVerify', 'ctx', asBytes(ctx), LIMITS.sigCtx));
    if (mode) body.mode = mode;
    const ret = await this.#req('POST', `${this.#baseUrl}/api/crypto/pqc/mldsa/verify`, body, token);
    return ret?.verified === true;
  }

  /**
   * X-Wing hybrid KEM (ML-KEM-768 + X25519, draft-connolly-cfrg-xwing-kem) to
   * two keys in the HEM: an MLKEM768 key and a CURVE25519 key, made there or
   * imported (encrypting to someone else's X-Wing key, whose public key is
   * pk_M ‖ pk_X). The result holds as long as either half does.
   *
   * Required scope: 'keymgmt:use:<kid>' and 'keymgmt:use:<extKid>' (one token, scope array)
   *
   * @param {string} token
   * @param {string} kid     The MLKEM768 key
   * @param {object} opts
   * @param {string} opts.extKid  The CURVE25519 key
   * @returns {Promise<{alg: string, ss: Uint8Array, ct: Uint8Array}>}  ss 32 B; ct 1120 B (ct_M ‖ ct_X)
   */
  async xwingEncaps(token, kid, opts) {
    token = await this.#auto(token, 'xwingEncaps', kid, opts);   // DEV-535: none passed - the SDK picks it
    const { extKid = null } = optsArg('xwingEncaps', arguments, 2);
    if (!extKid) throw new HemError('xwingEncaps: needs extKid, the CURVE25519 half', { code: 'invalid_arg' });
    const ret = await this.#req('POST', `${this.#baseUrl}/api/crypto/pqc/xwing/encaps`, { kid, ext_kid: extKid }, token);
    if (!ret.ss || !ret.ct) throw new HemError('Missing ss/ct in xwing/encaps response', { code: 'pqc_error' });
    return { alg: ret.alg, ss: fromB64(ret.ss), ct: fromB64(ret.ct) };
  }

  /**
   * X-Wing decapsulation with the two private keys made in the HEM (not
   * HPKE-only ones). A changed ciphertext of the right size gives an
   * unrelated secret, not an error (implicit rejection).
   *
   * Required scope: 'keymgmt:use:<kid>' and 'keymgmt:use:<extKid>'
   *
   * @param {string} token
   * @param {string} kid     The MLKEM768 key
   * @param {Uint8Array} ct  1120 bytes
   * @param {object} opts
   * @param {string} opts.extKid  The CURVE25519 key
   * @returns {Promise<Uint8Array>}  32-byte shared secret
   */
  async xwingDecaps(token, kid, ct, opts) {
    token = await this.#auto(token, 'xwingDecaps', kid, ct, opts);   // DEV-535: none passed - the SDK picks it
    const { extKid = null } = optsArg('xwingDecaps', arguments, 3);
    if (!extKid) throw new HemError('xwingDecaps: needs extKid, the CURVE25519 half', { code: 'invalid_arg' });
    const ret = await this.#req('POST', `${this.#baseUrl}/api/crypto/pqc/xwing/decaps`, { kid, ext_kid: extKid, ct: toB64(ct) }, token);
    if (!ret.ss) throw new HemError('No ss in xwing/decaps response', { code: 'pqc_error' });
    return fromB64(ret.ss);
  }

  /**
   * HPKE (RFC 9180) Base mode, single shot: encrypt to a recipient public
   * key. The result opens in any RFC 9180 implementation with the same suite.
   * The recipient is a key in the HEM (`{ kid }`, `{ kid, extKid }` for
   * X-Wing; a key pair needs the HPKE flag, an imported public key none), or a
   * key outside it (`{ pubkey, kem }`, then any valid token will do).
   *
   * KEMs: 'DHKEM-P256', 'DHKEM-P384', 'DHKEM-P521', 'DHKEM-X25519',
   * 'DHKEM-X448', 'MLKEM512', 'MLKEM768', 'MLKEM1024', 'X-Wing'. Without
   * `kdf` / `aead` the KEM's default suite is used.
   *
   * Required scope: 'keymgmt:use:<kid>' (and of extKid); any token with pubkey + kem
   *
   * @param {string} token
   * @param {{kid: string, extKid?: string} | {pubkey: Uint8Array, kem: string}} recipient
   * @param {Uint8Array|string} data  1..2048 bytes; seal a data key for more
   * @param {object} [opts]
   * @param {'HKDF-SHA256'|'HKDF-SHA384'|'HKDF-SHA512'} [opts.kdf]
   * @param {'AES128-GCM'|'AES256-GCM'|'CHACHA20-POLY1305'} [opts.aead]
   * @param {Uint8Array|string} [opts.info]  1..128 bytes
   * @param {Uint8Array} [opts.aad]  1..256 bytes
   * @returns {Promise<{enc: Uint8Array, ct: Uint8Array, suite: string, kem: string, kdf: string, aead: string}>}
   *          ct is the ciphertext with its 16-byte tag; suite the IANA ids 'kem-kdf-aead' in hex
   */
  async hpkeSeal(token, recipient, data, { kdf = null, aead = null, info = null, aad = null } = {}) {
    const body = {};
    if (recipient?.kid) {
      body.kid = recipient.kid;
      if (recipient.extKid) body.ext_kid = recipient.extKid;
    } else if (recipient?.pubkey instanceof Uint8Array && recipient.kem) {
      body.pubkey = toB64(recipient.pubkey);
      body.kem = recipient.kem;
    } else {
      throw new HemError('hpkeSeal: the recipient is { kid[, extKid] } or { pubkey: Uint8Array, kem }', { code: 'invalid_arg' });
    }
    applyHpkeSuite(body, { kdf, aead, info, aad });
    body.msg = toB64(checkLen('hpkeSeal', 'data', asBytes(data), LIMITS.cryptoMsg));
    const ret = await this.#req('POST', `${this.#baseUrl}/api/crypto/hpke/seal`, body, token);
    if (!ret.enc || !ret.ct) throw new HemError('Missing enc/ct in hpke/seal response', { code: 'hpke_error' });
    return { enc: fromB64(ret.enc), ct: fromB64(ret.ct), suite: ret.suite, kem: ret.kem, kdf: ret.kdf, aead: ret.aead };
  }

  /**
   * HPKE Base mode, single shot: open what was sealed to a key of the HEM -
   * by hpkeSeal() or any RFC 9180 implementation. The key (both for X-Wing)
   * must be a key pair with the HPKE flag. `kdf`, `aead`, `info` and `aad`
   * must be the sealer's; any difference is an authentication failure (406).
   *
   * Required scope: 'keymgmt:use:<kid>' (and of extKid)
   *
   * @param {string} token
   * @param {string} kid
   * @param {Uint8Array} enc  The encapsulated key, the KEM's length
   * @param {Uint8Array} ct   Ciphertext with its tag, 17..2064 bytes
   * @param {object} [opts]
   * @param {string} [opts.extKid]  The CURVE25519 key of an X-Wing pair
   * @param {string} [opts.kdf]
   * @param {string} [opts.aead]
   * @param {Uint8Array|string} [opts.info]
   * @param {Uint8Array} [opts.aad]
   * @returns {Promise<Uint8Array>}  The plaintext
   */
  async hpkeOpen(token, kid, enc, ct, { extKid = null, kdf = null, aead = null, info = null, aad = null } = {}) {
    const body = { kid };
    if (extKid) body.ext_kid = extKid;
    applyHpkeSuite(body, { kdf, aead, info, aad });
    body.enc = toB64(enc);
    body.ct = toB64(checkLen('hpkeOpen', 'ct', ct, LIMITS.cryptoCt, 17));
    const ret = await this.#req('POST', `${this.#baseUrl}/api/crypto/hpke/open`, body, token);
    if (typeof ret.plaintext !== 'string') throw new HemError('No plaintext in hpke/open response', { code: 'hpke_error' });
    return fromB64(ret.plaintext);
  }

  /**
   * Derive bytes from a stored HMAC key (SHA2-256/384/512) and hand them out:
   * HKDF (RFC 5869), or the NIST SP 800-108r1 KDF in counter mode (as PKCS#11
   * CKM_SP800_108_COUNTER_KDF). To keep the result inside the HEM as a key,
   * use deriveKey() with no peer instead.
   *
   * Required scope: 'keymgmt:use:<KID>'
   *
   * @param {string} token
   * @param {string} kid
   * @param {'HKDF'|'SP800-108'} alg
   * @param {number} len  16..128 bytes
   * @param {object} [opts]
   * @param {Uint8Array|string} [opts.salt]  1..128 bytes; HKDF only
   * @param {Uint8Array|string} [opts.info]  1..128 bytes, not 'encedo-...'; for SP 800-108 the
   *   fixed input between counter and L, normally Label ‖ 0x00 ‖ Context
   * @returns {Promise<Uint8Array>}
   */
  async kdf(token, kid, alg, len, { salt = null, info = null } = {}) {
    token = await this.#auto(token, 'kdf', kid);   // DEV-535: none passed - the SDK picks it
    if (salt !== null && alg !== 'HKDF') throw new HemError('kdf: a salt is for HKDF only', { code: 'invalid_arg' });
    const body = { kid, alg, len };
    if (salt !== null) body.salt = toB64(asBytes(salt));
    if (info !== null) body.info = toB64(asBytes(info));
    const ret = await this.#req('POST', `${this.#baseUrl}/api/crypto/kdf`, body, token);
    if (!ret.okm) throw new HemError('No okm in kdf response', { code: 'kdf_error' });
    return fromB64(ret.okm);
  }

  /**
   * The current one-time password of a stored SHA1 seed: TOTP (RFC 6238) by
   * the device clock, or HOTP (RFC 4226) at `counter`. The seed never leaves
   * the device. Keep the returned `step`: it is what otpVerify() matches
   * against, and what blocks a replay.
   *
   * Required scope: 'keymgmt:use:<KID>'
   *
   * @param {string} token
   * @param {string} kid  A SHA1 key (created, or derived over ECDH so an authenticator app can have it)
   * @param {object} [opts]
   * @param {'TOTP'|'HOTP'} [opts.mode='TOTP']
   * @param {6|8} [opts.digits=6]
   * @param {number} [opts.period=30]  TOTP, 15..300 s
   * @param {number} [opts.time]       TOTP, unix seconds; default the device clock (it must be set)
   * @param {number} [opts.counter]    HOTP, required
   * @returns {Promise<{code: string, step: number}>}
   */
  async otp(token, kid, opts = {}) {
    token = await this.#auto(token, 'otp', kid);   // DEV-535: none passed - the SDK picks it
    const ret = await this.#req('POST', `${this.#baseUrl}/api/crypto/hmac/otp`, otpBody(kid, opts), token);
    if (typeof ret.code !== 'string') throw new HemError('No code in hmac/otp response', { code: 'otp_error' });
    return { code: ret.code, step: ret.step };
  }

  /**
   * Check a one-time password in a window: TOTP steps T - window .. T +
   * window, HOTP counters counter .. counter + window. The device remembers no
   * used codes: refuse a `step` that is not larger than the last one accepted.
   *
   * Required scope: 'keymgmt:use:<KID>'
   *
   * @param {string} token
   * @param {string} kid
   * @param {string} code  `digits` decimal digits
   * @param {object} [opts]  As otp(), plus:
   * @param {number} [opts.window=1]  0..10
   * @returns {Promise<{verified: boolean, step?: number}>}  `step`: the matching step / counter
   */
  async otpVerify(token, kid, code, { window = null, ...opts } = {}) {
    token = await this.#auto(token, 'otpVerify', kid);   // DEV-535: none passed - the SDK picks it
    const body = { ...otpBody(kid, opts), code: String(code) };
    if (window !== null) body.window = window;
    const ret = await this.#req('POST', `${this.#baseUrl}/api/crypto/hmac/otp`, body, token);
    return ret?.verified === true ? { verified: true, step: ret.step } : { verified: false };
  }

  /**
   * Random bytes from the device's DRBG (seeded from its TRNG). Any valid
   * token, any role; before personalisation none.
   *
   * @param {string|null} token
   * @param {number} [n=32]  1..8192
   * @returns {Promise<Uint8Array>}
   */
  async random(token, n = 32) {
    if (!Number.isInteger(n) || n < 1 || n > 8192) throw new HemError(`random: n is 1..8192, got ${n}`, { code: 'invalid_arg' });
    const ret = await this.#req('GET', `${this.#baseUrl}/api/crypto/random/${n}`, null, token);
    if (!ret.rnd) throw new HemError('No rnd in random response', { code: 'random_error' });
    return fromB64(ret.rnd);
  }

  // -- System Management -------------------------------------------------------

  /**
   * Get device version information (hardware, bootloader, firmware).
   * No authentication required.
   *
   * Cheap and unauthenticated, which makes it the natural "is a device there at
   * all" probe — so it is the first method to take a budget. Bound it, or a
   * caller watching for a device that is not plugged in has no way to stop
   * waiting without leaving the request open.
   *
   * @param   {object}      [opts]
   * @param   {number}      [opts.timeoutMs]  Cancel the request after this long
   * @param   {AbortSignal} [opts.signal]     Cancel it from outside
   * @param   {string}      [opts.token]      Any valid token: adds `sd_csd` / `sd_cid` on an initialised PPA
   * @returns {Promise<{hwv: string, fwv: string, fwk: string, fws: string, fwc?: string,
   *          blv?: string, blk?: string, bls?: string, blc?: string, uis?: string,
   *          sd_csd?: string, sd_cid?: string}>}  `fwc` / `blc` (release CIDs) only in
   *          release builds; the bootloader fields only when its publisher is the firmware's
   */
  async getVersion({ token = null, ...opts } = {}) {
    const version = await this.#req('GET', `${this.#baseUrl}/api/system/version`, null, token, opts);
    this.#fw = parseFirmware(version);   // FW 1.4: what firmware() answers
    return version;
  }

  /**
   * Get current device status (init state, failure-lockdown state, hostname, ...).
   * No authentication required.
   *
   * @param   {object}      [opts]
   * @param   {number}      [opts.timeoutMs]
   * @param   {AbortSignal} [opts.signal]
   * @returns {Promise<object>}
   */
  async getStatus(opts = {}) {
    return this.#req('GET', `${this.#baseUrl}/api/system/status`, null, null, opts);
  }

  /**
   * Change the password this device is unlocked with. The new password never
   * travels: what goes over is the X25519 public key it derives to, and a proof
   * that whoever sent it can also do ECDH with the device — an HMAC of the
   * device's own nonce under the shared secret. A module that took a public key
   * without that proof would take one from anybody who could reach this endpoint.
   *
   * With a token the password issued (role `U`) the device also wants proof of
   * the current password (firmware DEV-519): the HMAC key is then the shared
   * secret of the new key followed by that of the current one, 64 bytes. A
   * stolen token alone no longer changes the password. With a token of the
   * 24 words (role `M`) the current password is not needed - that is how a
   * forgotten one is replaced.
   *
   * The master passphrase is not touched: this is the everyday password, and the
   * 24 words still open the device if it is forgotten.
   *
   * The device answers 400 when the proof does not match (a wrong current
   * password, an old nonce) and keeps the password it had.
   *
   * Required scope: 'system:config'
   *
   * @param {string} token        Bearer JWT
   * @param {string} newPassword
   * @param {{currentPassword?: string}} [opts]  required with a role `U` token
   * @returns {Promise<object>}
   * @throws {HemError} `plain_http_login` against an `http://` base URL without
   *   `allowPlainHttpLogin` (DEV-532), before any request
   */
  async setUserPassword(token, newPassword) {
    token = await this.#auto(token, 'setUserPassword');   // DEV-535: none passed - the SDK picks it
    const { currentPassword = null } = optsArg('setUserPassword', arguments, 2);
    const role = jwtParse(token)?.sub;
    if (role !== 'M' && currentPassword == null) {
      throw new HemError('A password-issued token changes the password only with the current one (currentPassword)',
        { code: 'current_password_required' });
    }
    this.#refusePlainHttp('Password change');   // DEV-532: before any request
    const cfg = await this.getConfig(token);
    const { eid, spk, nonce } = cfg;
    if (!eid || !spk || !nonce) {
      throw new HemError('The device did not send eid, spk and nonce to change a password against', { code: 'config_incomplete' });
    }
    // DEV-532: both keys are derived from the passwords typed here, never taken
    // from #sessionKey - a remembered password must not change the password.
    const user = await this.#deriveX25519(newPassword, eid);
    let shared = await x25519(user.privKey, fromB64(spk));
    if (role !== 'M') {   // DEV-519: the current password's shared secret follows the new one's
      const current = await this.#deriveX25519(currentPassword, eid);
      shared = concat(shared, await x25519(current.privKey, fromB64(spk)));
    }
    const hmacKey = await crypto.subtle.importKey('raw', shared, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
    const mac = new Uint8Array(await crypto.subtle.sign('HMAC', hmacKey, fromB64(nonce)));
    return this.setConfig(token, {
      userkey: user.pubkeyB64,
      userkey_nonce: nonce,
      userkey_hmac: toB64(mac),
    });
  }

  /**
   * Read the device configuration, with `spk` and `nonce` for a password change.
   *
   * Required scope: 'system:config', 'logger:get' or 'auth:ext:pair'
   *
   * @param {string} token  Bearer JWT
   * @returns {Promise<object>}  Config object (eid, user, email, hostname, ...)
   */
  async getConfig(token) {
    token = await this.#auto(token, 'getConfig');   // DEV-535: none passed - the SDK picks it
    return this.#req('GET', `${this.#baseUrl}/api/system/config`, null, token);
  }

  /**
   * Update the device configuration. Only known fields are applied; unknown
   * fields are ignored and reported back via `updated: false`.
   *
   * Required scope: 'system:config'
   *
   * @param {string} token  Bearer JWT
   * @param {object} cfg    Partial config, e.g. { user }, { email }, { origin } (hostname
   *   and ip are not settable)
   * @returns {Promise<{updated: boolean}>}
   */
  async setConfig(token, cfg) {
    token = await this.#auto(token, 'setConfig');   // DEV-535: none passed - the SDK picks it
    return this.#req('POST', `${this.#baseUrl}/api/system/config`, cfg, token);
  }

  /**
   * Reboot the device (~2 s after the answer). Refused with 409 while software
   * is being installed. Before personalisation no token is needed.
   *
   * Required scope: 'system:config', 'system:upgrade' or 'system:shutdown'
   *
   * @param {string} token  Bearer JWT
   * @returns {Promise<object>}
   */
  async reboot(token) {
    token = await this.#auto(token, 'reboot');   // DEV-535: none passed - the SDK picks it
    return this.#req('GET', `${this.#baseUrl}/api/system/reboot`, null, token);
  }

  /**
   * Stop the device's services: the USB device and the worker that served the
   * request. A token is always needed.
   *
   * Required scope: 'system:config' or 'system:shutdown'
   *
   * @param {string} token  Bearer JWT
   * @returns {Promise<object>}
   */
  async shutdown(token) {
    token = await this.#auto(token, 'shutdown');   // DEV-535: none passed - the SDK picks it
    return this.#req('GET', `${this.#baseUrl}/api/system/shutdown`, null, token);
  }

  /**
   * Run the self-tests (also those disabled by `cc_mode`) and read the key
   * repository statistics. The known-answer tests run in the background: the
   * answer carries `kat_busy` while one is still running. A second call while
   * a run is in progress gets 409.
   *
   * Required scope: 'system:config' (before personalisation: no token)
   *
   * @param {string} token  Bearer JWT
   * @returns {Promise<object>}
   */
  async selftest(token) {
    token = await this.#auto(token, 'selftest');   // DEV-535: none passed - the SDK picks it
    return this.#req('GET', `${this.#baseUrl}/api/system/selftest`, null, token);
  }

  /**
   * The key storage reclaim report: a dry run, nothing written. Deleted keys
   * leave holes that stay until a reclaim; `reclaimable` says whether
   * defragStart() would run one (no unreadable records, and 8 KB or more to
   * gain, or duplicate KIDs). Needs about 144 KB of free RAM on the device: a
   * 503 means try again later.
   *
   * Required scope: 'system:config'
   *
   * @param {string} token
   * @returns {Promise<{used: number, keys: number, deleted: number, deleted_size: number, invalid: number,
   *          duplicates: number, reclaimable: boolean, reclaimable_size: number, reserved: string}>}
   */
  async defragCheck(token) {
    token = await this.#auto(token, 'defragCheck');   // DEV-535: none passed - the SDK picks it
    return this.#req('GET', `${this.#baseUrl}/api/system/defrag/check`, null, token);
  }

  /**
   * Start the key storage reclaim. It runs at the next boot, before USB
   * starts, journalled so a power loss finishes it at the boot after; KIDs,
   * labels and keys do not change. `started: true` means the device restarts
   * about 2 s after the answer and is away for some seconds. With nothing to
   * reclaim nothing is written (`started: false`). Unreadable records refuse
   * it: HTTP 409, the report in `err.data`.
   *
   * Required scope: 'system:config'
   *
   * @param {string} token
   * @returns {Promise<{started: boolean, report: object|null}>}  report as defragCheck()
   */
  async defragStart(token) {
    token = await this.#auto(token, 'defragStart');   // DEV-535: none passed - the SDK picks it
    const r = await this.#req('GET', `${this.#baseUrl}/api/system/defrag/start`, null, token, { withStatus: true });
    return { started: r.status === 202, report: r.data && typeof r.data === 'object' ? r.data : null };
  }

  /**
   * Bootstrap a device that is not personalised yet (no token): start HTTPS
   * with a certificate, and on an EPA derive its attestation key. Each part is
   * accepted once per power-up (409 for a second one).
   *
   * - `tls`: PPA `{ emp, key, crt }` as for setConfig(); EPA `{ pkey, crt,
   *   hostname? }`. The certificate is checked by the HTTPS task after the
   *   answer; HTTPS starts only if it passes.
   * - `att` (EPA): the 32-byte module seed and an epoch 0..65535. The same
   *   seed, chip, slot and epoch always give the same P-256 key; the answer
   *   carries its CSR (subject key id = the SKID of the attestation tokens).
   *   With `crt` (the HEM attestation certificate of that key, DER) the device
   *   compares its public key with the derived one and answers `match`; a
   *   matching certificate is stored next to the key at personalisation and
   *   from then on returned by getAttestation() as `crt`. The key is stored at
   *   personalisation; a reset before that needs another bootstrap.
   *
   * In practice: sent by the host system the module sits in (the OpenWrt
   * inject procedure), whose firewall keeps the external interface closed
   * until the TLS certificate and the attestation material are in. No
   * application reaches a module in that state; the method is here so the
   * SDK covers the API one to one.
   *
   * @param {object} parts
   * @param {object} [parts.tls]
   * @param {{seed: Uint8Array, epoch: number, crt?: Uint8Array}} [parts.att]
   * @returns {Promise<{csr: Uint8Array|null, match: boolean|null}>}  The attestation
   *   key's CSR (DER) with `att`; `match` with `att.crt`, null without
   */
  async bootstrap({ tls = null, att = null } = {}) {
    const body = {};
    if (tls) body.tls = tls;
    if (att) {
      if (!(att.seed instanceof Uint8Array) || att.seed.length !== 32) {
        throw new HemError('bootstrap: att.seed is 32 bytes', { code: 'invalid_arg' });
      }
      if (!Number.isInteger(att.epoch) || att.epoch < 0 || att.epoch > 65535) {
        throw new HemError('bootstrap: att.epoch is an integer 0..65535', { code: 'invalid_arg' });
      }
      body.att = { seed: toB64(att.seed), epoch: att.epoch };
      if (att.crt != null) {
        if (!(att.crt instanceof Uint8Array)) throw new HemError('bootstrap: att.crt is DER bytes', { code: 'invalid_arg' });
        body.att.crt = toB64(checkLen('bootstrap', 'att.crt', att.crt, LIMITS.certDer));
      }
    }
    if (!body.tls && !body.att) throw new HemError('bootstrap: give tls, att or both', { code: 'invalid_arg' });
    const ret = await this.#req('POST', `${this.#baseUrl}/api/system/config`, body);
    const match = ret?.att?.match ?? ret?.match;
    return { csr: b64OrNull(ret?.att?.csr), match: typeof match === 'boolean' ? match : null };
  }

  // -- Firmware / UI Upgrade ---------------------------------------------------

  /**
   * Restart the device into the bootloader's low-level USB mode (~2 s after
   * the answer). It leaves the running firmware: the module is gone until the
   * bootloader is done with it.
   *
   * In practice: service and recovery; the Manager does not use it (uploads
   * over USB ACM have their own tool).
   *
   * Required scope: 'system:upgrade' or 'system:config'
   *
   * @param {string|null} token  Bearer JWT (none before personalisation)
   * @returns {Promise<void>}
   */
  async rebootToUsbMode(token) {
    token = await this.#auto(token, 'rebootToUsbMode');   // DEV-535: none passed - the SDK picks it
    return this.#req('GET', `${this.#baseUrl}/api/system/upgrade/usbmode`, null, token);
  }

  /**
   * Upload a firmware image to the device.
   *
   * The SDK takes the raw byte stream — obtaining it is the caller's job.
   * Two common cases:
   *
   *   // a) From a local file (Node.js):
   *   import { readFile } from 'node:fs/promises';
   *   const bytes = new Uint8Array(await readFile('./encedo_fw.hex'));
   *   await hem.uploadFirmware(token, bytes);
   *
   *   // b) From a URL or a file picker (browser):
   *   const bytes = new Uint8Array(await (await fetch(fwUrl)).arrayBuffer());
   *   // or from <input type="file">:
   *   // const bytes = new Uint8Array(await fileInput.files[0].arrayBuffer());
   *   await hem.uploadFirmware(token, bytes);
   *
   * Required scope: 'system:upgrade'
   *
   * @param {string}     token       Bearer JWT
   * The device takes the image under one of two names only, `firmware.bin`
   * (raw) or `firmware.hex` (Intel HEX), and below 3 MiB. The SDK picks the
   * name from the content - Intel HEX text starts with `:` - unless `format`
   * says otherwise.
   *
   * @param {string|null} token      Bearer JWT (none before personalisation)
   * @param {Uint8Array}  bytes      The image
   * @param {object}      [opts]
   * @param {'bin'|'hex'} [opts.format]  Default: from the first byte
   * @param {Function}    [opts.onProgress]  (loaded, total) in bytes -- browser only
   * @param {AbortSignal} [opts.signal]      Cancels the upload
   * @returns {Promise<void>}
   */
  async uploadFirmware(token, bytes, { format = null, onProgress = null, signal = null } = {}) {
    token = await this.#auto(token, 'uploadFirmware');   // DEV-535: none passed - the SDK picks it
    const hex = format ? format === 'hex' : bytes[0] === 0x3a;
    await this.#req('POST', `${this.#baseUrl}/api/system/upgrade/upload_fw`,
      bytes, token, { binary: true, filename: hex ? 'firmware.hex' : 'firmware.bin', onProgress, signal });
  }

  /**
   * Verify the firmware image previously uploaded with uploadFirmware(). The
   * device checks the signature in the background: it answers 201 or 202 while
   * it is still at it, and this resolves null then. A failed check is 406 and
   * throws. waitFirmwareCheck() does the polling.
   *
   * The image passed: firmware 1.3 answers 200 with no body and this resolves
   * true. Firmware 1.4 (DEV-530) answers 200 with a challenge for the broker,
   * `{ fws, newfws, epk, nonce, mac, genuine?, sig? }`, and this resolves that
   * object: the install needs the broker's approval of it, within 60 s, and
   * every 200 makes a new challenge and drops the previous one - so do not call
   * this again before installCheckedFirmware(token, check).
   *
   * Required scope: 'system:upgrade' or 'system:config'
   *
   * @param {string} token  Bearer JWT
   * @returns {Promise<true|object|null>}  null while the device is still checking
   */
  async checkFirmware(token, { signal = null } = {}) {
    token = await this.#auto(token, 'checkFirmware');   // DEV-535: none passed - the SDK picks it
    const r = await this.#req('GET', `${this.#baseUrl}/api/system/upgrade/check_fw`, null, token, { signal, withStatus: true });
    if (r.status !== 200) return null;
    return r.data && typeof r.data === 'object' && r.data.nonce ? r.data : true;
  }

  /**
   * Poll checkFirmware() until the device has verified the image. Rejects with
   * HemError `timeout`, `aborted`, or whatever the device answered (a 4xx means
   * the image did not verify).
   *
   * @param {string} token
   * @param {object} [opts]  pollInterval (4 s), pollTimeout (3 min), onPending, signal
   * @returns {Promise<true|object>}  The image passed: true (firmware 1.3) or the
   *   challenge for the broker (1.4) - hand it to installCheckedFirmware()
   */
  waitFirmwareCheck(token, { pollInterval = 4_000, pollTimeout = 180_000, onPending = null, signal = null } = {}) {
    return pollUntil(() => this.checkFirmware(token, { signal }), 'The firmware check did not finish in time', { pollInterval, pollTimeout, onPending, signal });
  }

  /**
   * Install the verified firmware image. The device reboots afterwards.
   *
   * Firmware 1.3: GET install_fw. Firmware 1.4 (DEV-530) installs only with the
   * broker's approval of the challenge checkFirmware() returned: POST install_fw
   * with `approval`, the answer of Broker.firmwareValidate() as it came; a GET
   * there is 404, so without `approval` this throws `fw_approval_required`.
   * installCheckedFirmware() does both. The upgrade from 1.3 to 1.4 is the 1.3
   * way: the module that answers is the old one.
   *
   * Required scope: 'system:upgrade' or 'system:config'
   *
   * @param {string} token  Bearer JWT
   * @param {object} [opts]
   * @param {object} [opts.approval]  Firmware 1.4: `{ iss, response }` from the broker
   * @returns {Promise<object>}
   * @throws {HemError} `fw_approval_required` on firmware 1.4 without `approval`; on 1.4
   *   406 = the approval did not match, 409 = no valid challenge (check again)
   */
  async installFirmware(token, { approval = null } = {}) {
    token = await this.#auto(token, 'installFirmware');   // DEV-535: none passed - the SDK picks it
    const url = `${this.#baseUrl}/api/system/upgrade/install_fw`;
    let r;
    if (approval) {
      r = await this.#req('POST', url, approval, token);
    } else {
      if (fwAtLeast(await this.firmware().catch(() => null), '1.4.0')) {
        throw new HemError('Firmware 1.4 installs only with the approval of the broker: installCheckedFirmware(token, check)', { code: 'fw_approval_required' });
      }
      r = await this.#req('GET', url, null, token);
    }
    this.#fw = undefined;   // the module comes back with another firmware: read it again
    return r;
  }

  /**
   * Install the image waitFirmwareCheck() / checkFirmware() passed, the way its
   * firmware wants it: `true` (1.3) installs at once; a challenge (1.4) goes to
   * the broker (Broker.firmwareValidate) and its answer to the module. All of it
   * has to fit in 60 s of the check, and the broker's answer works once.
   *
   * In practice: called right after waitFirmwareCheck(), with what it returned.
   *
   * Required scope: 'system:upgrade' or 'system:config'
   *
   * @param {string} token  Bearer JWT
   * @param {true|object} check  What the check resolved
   * @returns {Promise<object>}
   * @throws {HemError} `fw_device`, `fw_not_allowed`, `fw_unknown` from the broker
   *   (see Broker.firmwareValidate), `broker_error` / `network` when it cannot be reached
   */
  async installCheckedFirmware(token, check) {
    if (check === true) return this.installFirmware(token);
    if (!check || typeof check !== 'object') {
      throw new HemError('installCheckedFirmware: check is what waitFirmwareCheck() resolved', { code: 'invalid_arg' });
    }
    const approval = await this.#broker.firmwareValidate(check);
    return this.installFirmware(token, { approval });
  }

  /**
   * Upload a signed Manager archive (PPA). The device stores it as
   * `webroot.tar`, the only name it accepts, for checkUi() / installUi().
   * See uploadFirmware() for how to obtain the bytes.
   *
   * Required scope: 'system:upgrade'
   *
   * @param {string|null} token      Bearer JWT (none before personalisation)
   * @param {Uint8Array}  bytes      The signed tar
   * @param {object}      [opts]     onProgress, signal - as uploadFirmware()
   * @returns {Promise<void>}
   */
  async uploadUi(token, bytes, { onProgress = null, signal = null } = {}) {
    token = await this.#auto(token, 'uploadUi');   // DEV-535: none passed - the SDK picks it
    await this.#req('POST', `${this.#baseUrl}/api/system/upgrade/upload_ui`,
      bytes, token, { binary: true, filename: 'webroot.tar', onProgress, signal });
  }

  /**
   * Verify the UI bundle previously uploaded with uploadUi(). As with
   * checkFirmware(): null while the device is still checking, true once it
   * passed, 406 thrown when it failed. The device reports the final result
   * once; the next call starts a new check. waitUiCheck() polls.
   *
   * Required scope: 'system:upgrade' or 'system:config'
   *
   * @param {string} token  Bearer JWT
   * @returns {Promise<true|null>}
   */
  async checkUi(token, { signal = null } = {}) {
    token = await this.#auto(token, 'checkUi');   // DEV-535: none passed - the SDK picks it
    const r = await this.#req('GET', `${this.#baseUrl}/api/system/upgrade/check_ui`, null, token, { signal, withStatus: true });
    return r.status === 200 ? true : null;
  }

  /** Poll checkUi() until the device has verified the bundle; see waitFirmwareCheck(). */
  waitUiCheck(token, { pollInterval = 4_000, pollTimeout = 180_000, onPending = null, signal = null } = {}) {
    return pollUntil(() => this.checkUi(token, { signal }), 'The UI bundle check did not finish in time', { pollInterval, pollTimeout, onPending, signal });
  }

  /**
   * Install the verified UI bundle.
   *
   * Required scope: 'system:upgrade' or 'system:config'
   *
   * @param {string} token  Bearer JWT
   * @returns {Promise<object>}
   */
  async installUi(token) {
    token = await this.#auto(token, 'installUi');   // DEV-535: none passed - the SDK picks it
    return this.#req('GET', `${this.#baseUrl}/api/system/upgrade/install_ui`, null, token);
  }

  // -- Storage -----------------------------------------------------------------

  /**
   * Hide a disk from the USB host (PPA). The disk is the one in the token's
   * scope, e.g. 'storage:disk0' locks disk0.
   *
   * Required scope: 'storage:disk<N>' (or 'storage:disk<N>:rw')
   *
   * @param {string} token  Bearer JWT scoped to a specific disk
   * @returns {Promise<object>}
   */
  async lockStorage(token) {
    return this.#req('GET', `${this.#baseUrl}/api/storage/lock`, null, token);
  }

  /**
   * Show a disk to the USB host (PPA). The disk is the one in the token's
   * scope; without `mode` it is writable when the scope ends in ':rw' and
   * read-only otherwise. 'rw' needs a ':rw' scope (403 without), 'ro' forces
   * read-only.
   *
   * Required scope: 'storage:disk<N>' or 'storage:disk<N>:rw'
   *
   * @param {string} token
   * @param {object} [opts]
   * @param {'ro'|'rw'} [opts.mode]
   * @returns {Promise<void>}
   */
  async unlockStorage(token, { mode = null } = {}) {
    if (mode && mode !== 'ro' && mode !== 'rw') throw new HemError(`unlockStorage: mode is 'ro' or 'rw', not '${mode}'`, { code: 'invalid_arg' });
    await this.#req('GET', `${this.#baseUrl}/api/storage/unlock${mode ? '/' + mode : ''}`, null, token);
  }

  // -- Logger / Audit Log ------------------------------------------------------

  /**
   * The device log key (Ed25519) and its signature over the label
   * `encedo-logger-key:v1:` + a nonce (firmware DEV-519). The log key
   * certifies the per-file keys that sign every log line (verifyLog()).
   * Pass a fresh `nonce` of your own to make the answer a proof that the
   * device holds the key now; without one the device signs a time-based nonce
   * of its own, which can be replayed. verifyLoggerKey() checks the answer.
   *
   * Required scope: 'logger:get'
   *
   * @param {string} token
   * @param {object} [opts]
   * @param {Uint8Array} [opts.nonce]  32..64 random bytes
   * @returns {Promise<{key: string, nonce: string, nonce_signed: string}>}  base64
   */
  async getLoggerKey(token, { nonce = null } = {}) {
    token = await this.#auto(token, 'getLoggerKey');   // DEV-535: none passed - the SDK picks it
    if (nonce && (nonce.length < 32 || nonce.length > 64)) {
      throw new HemError(`getLoggerKey: nonce is ${nonce.length} bytes, must be 32..64`, { code: 'invalid_arg' });
    }
    const path = nonce ? `/api/logger/key/${toB64url(nonce)}` : '/api/logger/key';
    return this.#req('GET', `${this.#baseUrl}${path}`, null, token);
  }

  /**
   * One page of the downloadable log files (PPA): one file per power-up, id =
   * the power-up time as 8 hex digits, so sorting by id sorts by time. The
   * file of the current session is still being written; it is not listed and
   * its id comes back as `current`.
   *
   * Required scope: 'logger:get'
   *
   * @param {string} token
   * @param {object} [opts]
   * @param {number} [opts.offset=0]
   * @param {number} [opts.limit=128]  The device caps it at 128
   * @returns {Promise<{id: string[], offset: number, total: number, listed: number,
   *          oldest?: string, newest?: string, current?: string}>}
   */
  async listLogFiles(token, { offset = 0, limit = 128 } = {}) {
    token = await this.#auto(token, 'listLogFiles');   // DEV-535: none passed - the SDK picks it
    return this.#req('GET', `${this.#baseUrl}/api/logger/list/${offset}/${limit}`, null, token);
  }

  /**
   * Download one log file as text (PPA). The file the device is writing gives
   * HTTP 409 (`http_409`): it is not listed, but an id can still be asked for.
   *
   * Required scope: 'logger:get'
   *
   * @param {string} token
   * @param {string} id  8 hex digits, from listLogFiles()
   * @returns {Promise<string>}
   */
  async getLogFile(token, id) {
    token = await this.#auto(token, 'getLogFile');   // DEV-535: none passed - the SDK picks it
    return this.#req('GET', `${this.#baseUrl}/api/logger/${id}`, null, token);
  }

  // -- Provisioning (PPA: certificate for the device) ---------------------------

  /**
   * Install the certificate the broker issued for this device (PPA, before
   * personalisation). Fails with HTTP 406 on a device that already has a
   * certificate (or when it is not for this chip) and 409 on an initialised
   * one; an EPA has no such endpoint (404). POST /api/system/config/provisioning
   * one to one: no token needed (the device is not initialised yet).
   *
   * In practice: a factory step. A PPA is provisioned once, in production,
   * before personalisation, by the production tooling; a module in the field
   * already has its certificate and refuses (406 / 409). Here so the SDK
   * covers the API one to one.
   *
   * @param {object} cert   Result of Broker.provisioning()
   * @param {string|null} [token]
   * @returns {Promise<object>}
   */
  async installProvisioning(cert, token = null) {
    return this.#req('POST', `${this.#baseUrl}/api/system/config/provisioning`, cert, token);
  }

  /**
   * Provision the device if it still needs it (PPA): read the attestation, and
   * when it carries no certificate but a CSR and the chip's attestation key,
   * have the broker sign it and install the certificate.
   *
   * Resolves with the installed certificate, or null when there is nothing to
   * do: `crt` present (provisioned - a DIAG build also returns `csr` then), or
   * no `key` (an EPA, whose certificate comes with the bootstrap).
   *
   * GET config/attestation + Broker.provisioning() + installProvisioning():
   * the factory flow in one call.
   * In practice: a factory step. A PPA is provisioned once, in production,
   * before personalisation, by the production tooling; a module in the field
   * already has its certificate and refuses (406 / 409). Here so the SDK
   * covers the API one to one.
   *
   * @param {string|null} [token]  Any valid JWT; the attestation endpoint accepts any
   * @returns {Promise<object|null>}
   */
  async provision(token = null) {
    const att = await this.#req('GET', `${this.#baseUrl}/api/system/config/attestation`, null, token);
    if (att.crt || !att.csr || !att.key) return null;
    const cert = await this.#broker.provisioning({ csr: att.csr, key: att.key, genuine: att.genuine });
    await this.installProvisioning(cert, token);
    return cert;
  }

  // -- *.ence.do domain and TLS certificate ------------------------------------

  /**
   * Register `<prefix>.ence.do` for this device and install the TLS material.
   *
   * With `newCertificate` (default) the device first generates a CSR
   * (setConfig { gen_csr: true } -> { genuine, csr }); the broker signs it and
   * returns { emp, key, crt }, which is written back as { tls }. Without it the
   * broker re-issues the existing registration from the attestation alone.
   *
   * Required scope: 'system:config'
   *
   * @param {string} token   Bearer JWT
   * @param {string} prefix  Hostname prefix, e.g. 'my' for my.ence.do
   * @param {object} [opts]
   * @param {string} [opts.ip]                 LAN address the name should resolve to
   * @param {string} [opts.cname]              An EPA: the technical name the name points at (CNAME), instead of `ip`
   * @param {boolean} [opts.newCertificate=true]
   * @param {number} [opts.pollInterval=4000]  While an e-mail confirmation is waited for
   * @param {number} [opts.pollTimeout=240000]
   * @param {Function} [opts.onPending]        Called with the registration status each poll
   * @param {AbortSignal} [opts.signal]
   * @returns {Promise<object>}  The tls block installed on the device
   */
  async registerDomain(token, prefix, { ip = null, cname = null, newCertificate = true, pollInterval = 4_000, pollTimeout = 240_000, onPending = null, signal = null } = {}) {
    token = await this.#auto(token, 'registerDomain');   // DEV-535: none passed - the SDK picks it
    let genuine, csr = null;
    if (newCertificate) {
      const req = await this.#req('POST', `${this.#baseUrl}/api/system/config`, { gen_csr: true }, token);
      genuine = req.genuine;
      csr = req.csr;
    }
    // The device attestation of an initialised module comes from
    // config/attestation (any token); the auth challenge carries none.
    if (!genuine) genuine = (await this.getAttestation(token)).genuine;
    if (!genuine) throw new HemError('No attestation (genuine) available for domain registration', { code: 'domain_error' });

    let tls = await this.#broker.domainRegister(prefix, { genuine, csr, ip, cname });
    // A prefix of the owner's choosing is confirmed by e-mail first: the broker
    // answers with an id, and the tls block follows once the owner has clicked.
    if (!tls?.crt && tls?.id) tls = await this.#broker.waitDomain(tls.id, { pollInterval, pollTimeout, onPending, signal });
    await this.#req('POST', `${this.#baseUrl}/api/system/config`, { tls }, token);
    return tls;
  }

  // -- Audit log verification --------------------------------------------------

  /**
   * Fetch one log file and verify it against the device log key, after the
   * device has proved it holds that key by signing a fresh nonce of ours.
   * See verifyLog() for the format and the result; `keyProven` false means the
   * key did not sign the nonce, so a verified file proves nothing about this device.
   *
   * Required scope: 'logger:get'
   *
   * @param {string} token
   * @param {string} id   From listLogFiles()
   * @returns {Promise<{ok: boolean, keyProven: boolean, text: string, [k: string]: any}>}
   */
  async verifyLogFile(token, id) {
    token = await this.#auto(token, 'verifyLogFile');   // DEV-535: none passed - the SDK picks it
    const nonce = crypto.getRandomValues(new Uint8Array(32));
    const loggerKey = await this.getLoggerKey(token, { nonce });
    const keyProven = await verifyLoggerKey(loggerKey, nonce);
    const text = await this.getLogFile(token, id);
    const result = await verifyLog(loggerKey.key, typeof text === 'string' ? text : JSON.stringify(text));
    return { ...result, ok: result.ok && keyProven, keyProven, text };
  }

}

// --- Attestation (attest.encedo.com) ---------------------------------------
//
// A HEM attests itself, and optionally one of its keys, with a JWT signed by
// its device key (POST /api/system/config/attestation, HEM.attest()). Checking
// it has three levels, from what needs nothing to what needs Encedo:
//
//   1      Attest.verify(): the token itself - ES256 by the key in its header,
//          the header kid = hash of that key, the claims, and the key's proof
//          of possession against a challenge from Attest.prepare(). Pure Web
//          Crypto, no network.
//   1_ext  attest.verifyDevice(): the device certificate (`crt` of
//          HEM.getAttestation()) carries the same key and chains to the Encedo
//          Root CA, pinned here by its SHA-256. The CA certificates come from
//          attest.encedo.com/v1/device/pki (or are passed in); offline once fetched.
//   2      attest.validate(): attest.encedo.com checks token and device
//          against the issued-certificate registry and the revocation lists.
//
// Device certificates are not limited by their dates: a HEM cannot renew its
// own. Revocation lists are checked by level 2 only. An EPA has no device
// certificate yet; for it level 1 and level 2 are what there is.

const ATTEST_ISS = 'https://attest.encedo.com';
const ATTEST_TYP = 'encedo-attest+jwt';
/** SHA-256 of the DER of the Encedo Root CA (pki.encedo.com). */
const ENCEDO_ROOT_SHA256 = 'b28f4ee4cf26028260cf4f0db18bd2fb7234d172925797dca7f81e53a2816e9c';
/**
 * SHA-256 of the DER of the CAs that issue device certificates (pki.encedo.com):
 * Encedo Custody CA (HEM PPA) and Encedo EPA Custody CA (HEM EPA). The root has
 * another branch, the Encedo Signer CA (firmware release keys); a certificate
 * from it chains to the same root but is not a device.
 */
const ENCEDO_DEVICE_CA_SHA256 = Object.freeze([
  '1f1751e757c04ed3e8a897f8793bef6ae41e707c5e0d5545df9ecd9c1dec5c67',   // Encedo Custody CA
  'fa6b1688b86e6e6e3bdff8efec29de3d77eb8bdd11237c723f16e1ad85f5591e',   // Encedo EPA Custody CA
]);
const POP_SIG = 'encedo-attest-pop:v1:sig';
const POP_ECDH = 'encedo-attest-pop:v1:ecdh';

// The NIST curves the PoP and the certificates use: WebCrypto names, sizes,
// and the curve equation y^2 = x^3 - 3x + b (mod p) to decompress a point -
// the device hands out compressed points, WebCrypto takes uncompressed ones.
const NIST_CURVES = {
  SECP256R1: {
    name: 'P-256', size: 32, hash: 'SHA-256', oid: '1.2.840.10045.3.1.7',
    p: 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn,
    b: 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604bn,
  },
  SECP384R1: {
    name: 'P-384', size: 48, hash: 'SHA-384', oid: '1.3.132.0.34',
    p: 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffffn,
    b: 0xb3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aefn,
  },
  SECP521R1: {
    name: 'P-521', size: 66, hash: 'SHA-512', oid: '1.3.132.0.35',
    p: (1n << 521n) - 1n,
    b: 0x0051953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00n,
  },
};
const CURVE_BY_OID = Object.fromEntries(Object.values(NIST_CURVES).map(c => [c.oid, c]));

const toHex = (b) => Array.from(b, x => x.toString(16).padStart(2, '0')).join('');
const bigOf = (b) => b.reduce((n, x) => (n << 8n) | BigInt(x), 0n);
function bytesOf(n, size) {
  const out = new Uint8Array(size);
  for (let i = size - 1; i >= 0; i--) { out[i] = Number(n & 0xffn); n >>= 8n; }
  return out;
}
function modPow(b, e, m) {
  let r = 1n; b %= m;
  for (; e > 0n; e >>= 1n) { if (e & 1n) r = (r * b) % m; b = (b * b) % m; }
  return r;
}
const concat = (...parts) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
};

/**
 * A point as 04 || x || y; a compressed one (02/03 || x) is decompressed and
 * must lie on the curve. y^2 = x^3 + a x + b, a = -3 for the NIST curves, 0
 * for secp256k1; all four have p = 3 mod 4. Anything else throws.
 */
function uncompressPoint(curve, point) {
  const { p, b, size } = curve;
  if (point?.[0] === 0x04 && point.length === 1 + 2 * size) return point;
  if (!((point?.[0] === 0x02 || point?.[0] === 0x03) && point.length === 1 + size)) {
    throw new HemError(`not a ${curve.name} point`, { code: 'invalid_arg' });
  }
  const x = bigOf(point.subarray(1));
  const rhs = ((x * x * x + (curve.a ?? -3n) * x + b) % p + p) % p;
  let y = modPow(rhs, (p + 1n) / 4n, p);
  if (x >= p || (y * y) % p !== rhs) throw new HemError(`not a ${curve.name} point`, { code: 'invalid_arg' });
  if (Number(y & 1n) !== (point[0] & 1)) y = p - y;
  return concat([0x04], bytesOf(x, size), bytesOf(y, size));
}
const compressPoint = (u) => concat([0x02 | (u[u.length - 1] & 1)], u.subarray(1, 1 + (u.length - 1) / 2));

/** One field of the PoP canonical input: uint16 big-endian length, then the bytes. */
const canonField = (bytes) => concat([bytes.length >> 8, bytes.length & 0xff], bytes);

// -- the PoP crypto: what WebCrypto has, and secp256k1 and HPKE written out ---
//
// X448, Ed448, ML-DSA and ML-KEM are newer WebCrypto algorithms: Node 24.7+ has
// all four (ML-DSA / ML-KEM through the "modern algorithms" additions:
// 'raw-public' keys, encapsulateBits), browsers have none of them so far
// (2026-12). Where one is missing the SDK says so (HemError 'unsupported') and
// points to the challenge mode of attest.encedo.com, which checks every PoP.
// secp256k1 is in no WebCrypto: it is done here with BigInt (verifier side
// only - an ECDSA check on public data, and one ephemeral ECDH key).

const POP_KEM = 'encedo-attest-pop:v1:kem';
const POP_HPKE = 'encedo-attest-pop:v1:hpke';

/** The key types each PoP method takes (API reference, "PoP method by key type"; attest challenge API). */
const POP_TYPES = Object.freeze({
  ecdh: ['SECP256R1', 'SECP384R1', 'SECP521R1', 'SECP256K1', 'CURVE25519', 'CURVE448'],
  kem: ['MLKEM512', 'MLKEM768', 'MLKEM1024'],
  hpke: ['SECP256R1', 'SECP384R1', 'SECP521R1', 'CURVE25519', 'CURVE448', 'MLKEM512', 'MLKEM768', 'MLKEM1024'],
});
const MONTGOMERY = { CURVE25519: { name: 'X25519', size: 32 }, CURVE448: { name: 'X448', size: 56 } };
const MLKEM_ALG = { MLKEM512: 'ML-KEM-512', MLKEM768: 'ML-KEM-768', MLKEM1024: 'ML-KEM-1024' };
const SIG_ALG = { ED25519: 'Ed25519', ED448: 'Ed448', MLDSA44: 'ML-DSA-44', MLDSA65: 'ML-DSA-65', MLDSA87: 'ML-DSA-87' };

function unsupportedAlg(op, alg) {
  return new HemError(`${op}: this runtime's WebCrypto has no ${alg} - check this PoP at attest.encedo.com instead `
    + '(attest.challenge(), then attest.validate(jwt, { challenge }))', { code: 'unsupported' });
}

/**
 * Run a WebCrypto call on an algorithm the runtime may lack. NotSupportedError
 * (an unknown algorithm) and TypeError (an unknown key format such as
 * 'raw-public', or no encapsulateBits) are 'unsupported'; DataError (bytes that
 * are not such a key) is 'invalid_arg'.
 */
async function withAlg(op, alg, fn) {
  try {
    return await fn();
  } catch (e) {
    if (e instanceof HemError) throw e;
    if (e?.name === 'NotSupportedError' || e instanceof TypeError) throw unsupportedAlg(op, alg);
    if (e?.name === 'DataError') throw new HemError(`${op}: not a ${alg} public key`, { code: 'invalid_arg' });
    throw e;
  }
}

const HASH_LEN = { 'SHA-256': 32, 'SHA-384': 48, 'SHA-512': 64 };

/** An HMAC key, non-extractable. An empty key is Nh zero bytes - the same HMAC (RFC 2104 pads with zeros), which WebCrypto refuses to import empty. */
function hmacKey(hash, bytes) {
  return crypto.subtle.importKey('raw', bytes.length ? bytes : new Uint8Array(HASH_LEN[hash]), { name: 'HMAC', hash }, false, ['sign']);
}
async function hmac(hash, key, data) {
  const k = key instanceof Uint8Array ? await hmacKey(hash, key) : key;
  return new Uint8Array(await crypto.subtle.sign('HMAC', k, data));
}

/**
 * The MAC key of an ECDH / KEM PoP: HKDF-SHA256(IKM = ss, salt = nonce, info,
 * 32 B), as a non-extractable HMAC key (API reference, "PoP canonical input").
 * HKDF written out on HMAC (one block: L = Nh): WebCrypto HKDF in Node takes
 * at most 1024 bytes of info, and a KEM PoP's info carries the ML-KEM key (up to 1568 B).
 */
async function popMacKey(ss, nonce, info) {
  const prk = await hmac('SHA-256', nonce, ss);
  const raw = await hmac('SHA-256', prk, concat(info, [1]));
  const key = await hmacKey('SHA-256', raw);
  prk.fill(0); raw.fill(0);
  return key;
}

// secp256k1 (SEC 2): y^2 = x^3 + 7. Jacobian coordinates, the point at infinity has Z = 0.
const SECP256K1 = {
  name: 'secp256k1', size: 32, hash: 'SHA-256', a: 0n, b: 7n,
  p: 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn,
  n: 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n,
  G: [0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n, 0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n, 1n],
};
const k1m = (a) => { const r = a % SECP256K1.p; return r < 0n ? r + SECP256K1.p : r; };
const K1_INF = [0n, 1n, 0n];
function k1Double([X, Y, Z]) {
  if (Z === 0n || Y === 0n) return K1_INF;
  const A = k1m(X * X), B = k1m(Y * Y), C = k1m(B * B);
  const D = k1m(2n * (k1m((X + B) * (X + B)) - A - C)), E = k1m(3n * A);
  const X3 = k1m(E * E - 2n * D);
  return [X3, k1m(E * (D - X3) - 8n * C), k1m(2n * Y * Z)];
}
function k1Add(P, Q) {
  const [X1, Y1, Z1] = P, [X2, Y2, Z2] = Q;
  if (Z1 === 0n) return Q;
  if (Z2 === 0n) return P;
  const Z1Z1 = k1m(Z1 * Z1), Z2Z2 = k1m(Z2 * Z2);
  const U1 = k1m(X1 * Z2Z2), U2 = k1m(X2 * Z1Z1);
  const S1 = k1m(Y1 * Z2 * Z2Z2), S2 = k1m(Y2 * Z1 * Z1Z1);
  const H = k1m(U2 - U1), r = k1m(2n * (S2 - S1));
  if (H === 0n) return r === 0n ? k1Double(P) : K1_INF;
  const I = k1m(4n * H * H), J = k1m(H * I), V = k1m(U1 * I);
  const X3 = k1m(r * r - J - 2n * V);
  return [X3, k1m(r * (V - X3) - 2n * S1 * J), k1m((k1m((Z1 + Z2) * (Z1 + Z2)) - Z1Z1 - Z2Z2) * H)];
}
/** k * P, a Montgomery ladder: the same steps for every bit (BigInt itself makes no timing promise). */
function k1Mul(k, P) {
  let R0 = K1_INF, R1 = P;
  for (let i = 255n; i >= 0n; i--) {
    if ((k >> i) & 1n) { R0 = k1Add(R0, R1); R1 = k1Double(R1); } else { R1 = k1Add(R0, R1); R0 = k1Double(R0); }
  }
  return R0;
}
function k1Affine([X, Y, Z]) {
  if (Z === 0n) return null;
  const zi = modPow(Z, SECP256K1.p - 2n, SECP256K1.p), z2 = k1m(zi * zi);
  return [k1m(X * z2), k1m(Y * z2 * zi)];
}
const k1Point = (u) => [bigOf(u.subarray(1, 33)), bigOf(u.subarray(33, 65)), 1n];

/** ECDSA secp256k1 with SHA-256, raw r || s, over msg; `pub` uncompressed (on the curve - uncompressPoint checked it). */
async function k1Verify(pub, sig, msg) {
  const { n, G } = SECP256K1;
  if (sig.length !== 64) return false;
  const r = bigOf(sig.subarray(0, 32)), s = bigOf(sig.subarray(32));
  if (r <= 0n || r >= n || s <= 0n || s >= n) return false;
  const e = bigOf(await sha256(msg)) % n, w = modPow(s, n - 2n, n);
  const R = k1Affine(k1Add(k1Mul((e * w) % n, G), k1Mul((r * w) % n, k1Point(pub))));
  return R !== null && R[0] % n === r;
}

/** An ephemeral secp256k1 key: its compressed public key and a function that agrees a secret (x of d * peer) - the scalar stays in the closure. */
function k1Ephemeral() {
  const { n, G } = SECP256K1;
  let d;
  do { d = bigOf(crypto.getRandomValues(new Uint8Array(32))); } while (d === 0n || d >= n);
  const [x, y] = k1Affine(k1Mul(d, G));
  const derive = (peer) => {
    const S = k1Affine(k1Mul(d, k1Point(uncompressPoint(SECP256K1, peer))));
    if (!S) throw new HemError('secp256k1: the shared point is at infinity', { code: 'invalid_arg' });
    return bytesOf(S[0], 32);
  };
  return { pub: concat([0x02 | Number(y & 1n)], bytesOf(x, 32)), derive };
}

/**
 * The verifier's ephemeral key of an ECDH PoP, by the attested key's type:
 * `pub` in the firmware form (NIST and secp256k1 compressed, X25519 / X448
 * raw), `priv` a non-extractable CryptoKey (secp256k1: a function).
 */
async function ecdhEphemeral(op, type) {
  if (type === 'SECP256K1') { const e = k1Ephemeral(); return { pub: e.pub, priv: e.derive }; }
  if (NIST_CURVES[type]) {
    const eph = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: NIST_CURVES[type].name }, false, ['deriveBits']);
    return { pub: compressPoint(new Uint8Array(await crypto.subtle.exportKey('raw', eph.publicKey))), priv: eph.privateKey };
  }
  const m = MONTGOMERY[type];
  const eph = await withAlg(op, m.name, () => crypto.subtle.generateKey({ name: m.name }, false, ['deriveBits']));
  return { pub: new Uint8Array(await crypto.subtle.exportKey('raw', eph.publicKey)), priv: eph.privateKey };
}

/** ECDH(ephemeral private, peer public in the firmware form) -> the shared secret (NIST / secp256k1: x, X25519 / X448: u). */
async function ecdhAgree(type, priv, peer) {
  if (typeof priv === 'function') return priv(peer);
  const curve = NIST_CURVES[type];
  const m = MONTGOMERY[type];
  const alg = curve ? { name: 'ECDH', namedCurve: curve.name } : { name: m.name };
  const key = await crypto.subtle.importKey('raw', curve ? uncompressPoint(curve, peer) : peer, alg, false, []);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: alg.name, public: key }, priv, (curve ?? m).size * 8));
}

/** ML-KEM encapsulation to `pub` (FIPS 203 encoded): { ss (32 B), ct }. */
async function mlkemEncap(op, name, pub) {
  if (typeof crypto.subtle.encapsulateBits !== 'function') throw unsupportedAlg(op, name);
  const key = await withAlg(op, name, () => crypto.subtle.importKey('raw-public', pub, { name }, false, ['encapsulateBits']));
  const { sharedKey, ciphertext } = await crypto.subtle.encapsulateBits({ name }, key);
  return { ss: new Uint8Array(sharedKey), ct: new Uint8Array(ciphertext) };
}

/** Does `sig` verify for a key of `type` (key.pubkey.primary form) over msg? 'ok' | 'fail' | 'unsupported'. */
async function sigPopResult(type, pub, sig, msg) {
  try {
    if (NIST_CURVES[type]) {
      const curve = NIST_CURVES[type];
      const key = await crypto.subtle.importKey('raw', uncompressPoint(curve, pub), { name: 'ECDSA', namedCurve: curve.name }, false, ['verify']);
      return await crypto.subtle.verify({ name: 'ECDSA', hash: curve.hash }, key, sig, msg) ? 'ok' : 'fail';
    }
    if (type === 'SECP256K1') return await k1Verify(uncompressPoint(SECP256K1, pub), sig, msg) ? 'ok' : 'fail';
    const name = SIG_ALG[type];
    if (!name) return 'unsupported';
    const key = await crypto.subtle.importKey(name.startsWith('ML-DSA') ? 'raw-public' : 'raw', pub, { name }, false, ['verify']);
    return await crypto.subtle.verify({ name }, key, sig, msg) ? 'ok' : 'fail';   // pure EdDSA; ML-DSA with the empty context
  } catch (e) {
    return e?.name === 'NotSupportedError' || e instanceof TypeError ? 'unsupported' : 'fail';
  }
}

// -- HPKE (RFC 9180), Base mode, the sender side, export only (AEAD 0xFFFF) ---
// Enough for the verifier of an HPKE PoP: SetupBaseS, then Export. KEMs as the
// HEM names them (hpkeSeal): the DHKEMs and ML-KEM (draft-ietf-hpke-pq: the
// shared secret is the ML-KEM one as it is, enc is the ciphertext). Not
// X-Wing: the HEM has no X-Wing key to attest.

const HPKE_KEMS = {
  'DHKEM-P256': { id: 0x0010, kdf: 'HKDF-SHA256', curve: NIST_CURVES.SECP256R1, hash: 'SHA-256', nsecret: 32 },
  'DHKEM-P384': { id: 0x0011, kdf: 'HKDF-SHA384', curve: NIST_CURVES.SECP384R1, hash: 'SHA-384', nsecret: 48 },
  'DHKEM-P521': { id: 0x0012, kdf: 'HKDF-SHA512', curve: NIST_CURVES.SECP521R1, hash: 'SHA-512', nsecret: 64 },
  'DHKEM-X25519': { id: 0x0020, kdf: 'HKDF-SHA256', mont: MONTGOMERY.CURVE25519, hash: 'SHA-256', nsecret: 32 },
  'DHKEM-X448': { id: 0x0021, kdf: 'HKDF-SHA512', mont: MONTGOMERY.CURVE448, hash: 'SHA-512', nsecret: 64 },
  MLKEM512: { id: 0x0040, kdf: 'HKDF-SHA256', mlkem: 'ML-KEM-512' },
  MLKEM768: { id: 0x0041, kdf: 'HKDF-SHA256', mlkem: 'ML-KEM-768' },
  MLKEM1024: { id: 0x0042, kdf: 'HKDF-SHA512', mlkem: 'ML-KEM-1024' },
};
const HPKE_KDFS = {
  'HKDF-SHA256': { id: 0x0001, hash: 'SHA-256' },
  'HKDF-SHA384': { id: 0x0002, hash: 'SHA-384' },
  'HKDF-SHA512': { id: 0x0003, hash: 'SHA-512' },
};
/** The AEAD only names the suite here (its id is in suite_id); nothing is sealed. 0xFFFF: export only. */
const HPKE_AEADS = { 'AES128-GCM': 0x0001, 'AES256-GCM': 0x0002, 'CHACHA20-POLY1305': 0x0003, EXPORT_ONLY: 0xffff };
/** The HPKE KEM of a HEM key type with the HPKE mode; its default KDF is the PoP's (API reference, HPKE suites). */
const HPKE_KEM_OF_TYPE = {
  SECP256R1: 'DHKEM-P256', SECP384R1: 'DHKEM-P384', SECP521R1: 'DHKEM-P521', CURVE25519: 'DHKEM-X25519',
  CURVE448: 'DHKEM-X448', MLKEM512: 'MLKEM512', MLKEM768: 'MLKEM768', MLKEM1024: 'MLKEM1024',
};
const HPKE_V1 = strToBytes('HPKE-v1');
const u16be = (n) => new Uint8Array([n >> 8, n & 0xff]);
const NO_BYTES = new Uint8Array(0);

/** LabeledExtract(salt, label, ikm) = HKDF-Extract(salt, "HPKE-v1" || suite_id || label || ikm). */
const labeledExtract = (hash, suite, salt, label, ikm) => hmac(hash, salt, concat(HPKE_V1, suite, strToBytes(label), ikm));

/** LabeledExpand(prk, label, info, L) = HKDF-Expand(prk, I2OSP(L, 2) || "HPKE-v1" || suite_id || label || info, L). */
async function labeledExpand(hash, suite, prk, label, info, L) {
  const key = prk instanceof Uint8Array ? await hmacKey(hash, prk) : prk;
  const fullInfo = concat(u16be(L), HPKE_V1, suite, strToBytes(label), info);
  const out = [];
  let t = NO_BYTES;
  for (let i = 1, n = 0; n < L; i++) { t = await hmac(hash, key, concat(t, fullInfo, [i])); out.push(t); n += t.length; }
  return concat(...out).subarray(0, L);
}

/** Encap(pkR) -> { ss, enc }. pkR in the HPKE serialized form (NIST uncompressed). */
async function hpkeEncap(op, kem, pkR) {
  if (kem.mlkem) { const { ss, ct } = await mlkemEncap(op, kem.mlkem, pkR); return { ss, enc: ct }; }
  const alg = kem.curve ? { name: 'ECDH', namedCurve: kem.curve.name } : { name: kem.mont.name };
  const peer = await withAlg(op, alg.namedCurve ?? alg.name, () => crypto.subtle.importKey('raw', pkR, alg, false, []));
  const eph = await crypto.subtle.generateKey(alg, false, ['deriveBits']);
  const enc = new Uint8Array(await crypto.subtle.exportKey('raw', eph.publicKey));
  let dh;
  try {
    dh = new Uint8Array(await crypto.subtle.deriveBits({ name: alg.name, public: peer }, eph.privateKey, (kem.curve ?? kem.mont).size * 8));
  } catch {
    dh = null;     // WebCrypto refuses an all-zero X25519 / X448 output
  }
  if (!dh || dh.every((b) => b === 0)) throw new HemError(`${op}: the recipient key gives a zero shared secret`, { code: 'invalid_arg' });
  const suite = concat(strToBytes('KEM'), u16be(kem.id));
  const prk = await labeledExtract(kem.hash, suite, NO_BYTES, 'eae_prk', dh);
  const ss = await labeledExpand(kem.hash, suite, prk, 'shared_secret', concat(enc, pkR), kem.nsecret);
  dh.fill(0); prk.fill(0);
  return { ss, enc };
}

/**
 * SetupBaseS(pkR, info), by default with AEAD 0xFFFF: { enc, ctx } where ctx
 * holds the exporter secret as a non-extractable HMAC key - nothing else is
 * kept (no AEAD key: this sender only exports).
 */
async function hpkeSetupS(op, kemName, kdfName, pkR, info, aeadName = 'EXPORT_ONLY') {
  const kem = HPKE_KEMS[kemName];
  const kdf = HPKE_KDFS[kdfName ?? kem?.kdf];
  const aead = HPKE_AEADS[aeadName];
  if (!kem) throw new HemError(`${op}: kem is one of ${Object.keys(HPKE_KEMS).join(', ')}`, { code: 'invalid_arg' });
  if (!kdf) throw new HemError(`${op}: kdf is one of ${Object.keys(HPKE_KDFS).join(', ')}`, { code: 'invalid_arg' });
  if (!aead) throw new HemError(`${op}: aead is one of ${Object.keys(HPKE_AEADS).join(', ')}`, { code: 'invalid_arg' });
  const pk = kem.curve ? uncompressPoint(kem.curve, pkR) : pkR;
  const { ss, enc } = await hpkeEncap(op, kem, pk);
  const suite = concat(strToBytes('HPKE'), u16be(kem.id), u16be(kdf.id), u16be(aead));
  const ksc = concat([0], await labeledExtract(kdf.hash, suite, NO_BYTES, 'psk_id_hash', NO_BYTES),
    await labeledExtract(kdf.hash, suite, NO_BYTES, 'info_hash', info));
  const secret = await labeledExtract(kdf.hash, suite, ss, 'secret', NO_BYTES);
  const exp = await labeledExpand(kdf.hash, suite, secret, 'exp', ksc, HASH_LEN[kdf.hash]);
  const ctx = { hash: kdf.hash, suite, exporter: await hmacKey(kdf.hash, exp) };
  ss.fill(0); secret.fill(0); exp.fill(0);
  return { enc, ctx };
}

/** Context.Export(exporter_context, L) = LabeledExpand(exporter_secret, "sec", exporter_context, L). */
const hpkeExportFrom = (ctx, exporterContext, L) => labeledExpand(ctx.hash, ctx.suite, ctx.exporter, 'sec', exporterContext, L);

/**
 * HPKE (RFC 9180) Base mode, the sender side, export only: SetupBaseS(pkR,
 * info), then Export(exporterContext, length) - computed here, not in a HEM.
 * It is what the verifier of an HPKE PoP runs (Attest.prepare() does it for
 * you); a recipient holding the private key gets the same secret from `enc`
 * (in a HEM: the HPKE PoP of an attestation). The suite's AEAD is export-only
 * (0xFFFF) unless `aead` names one - it changes the secret (it is part of the
 * suite id), nothing is sealed.
 *
 * KEMs as hpkeSeal() names them, without X-Wing: 'DHKEM-P256', 'DHKEM-P384',
 * 'DHKEM-P521', 'DHKEM-X25519', 'DHKEM-X448', 'MLKEM512', 'MLKEM768',
 * 'MLKEM1024'. A NIST key may be compressed. X448 and ML-KEM need a runtime
 * with them in WebCrypto (Node 24.7+; no browser so far), else 'unsupported'.
 *
 * @param {{pubkey: Uint8Array, kem: string}} recipient
 * @param {Uint8Array|string} info
 * @param {Uint8Array|string} exporterContext
 * @param {number} length  1..255 * Nh bytes
 * @param {object} [opts]
 * @param {'HKDF-SHA256'|'HKDF-SHA384'|'HKDF-SHA512'} [opts.kdf]  Default: the KEM's (as the HEM's)
 * @param {'AES128-GCM'|'AES256-GCM'|'CHACHA20-POLY1305'|'EXPORT_ONLY'} [opts.aead='EXPORT_ONLY']
 * @returns {Promise<{enc: Uint8Array, secret: Uint8Array}>}
 */
async function hpkeSendExport(recipient, info, exporterContext, length, opts) {
  const { kdf = null, aead = 'EXPORT_ONLY' } = optsArg('hpkeSendExport', arguments, 4);
  if (!(recipient?.pubkey instanceof Uint8Array) || typeof recipient.kem !== 'string') {
    throw new HemError('hpkeSendExport: the recipient is { pubkey: Uint8Array, kem }', { code: 'invalid_arg' });
  }
  const hash = HPKE_KDFS[kdf ?? HPKE_KEMS[recipient.kem]?.kdf]?.hash;
  if (!Number.isInteger(length) || length < 1 || (hash && length > 255 * HASH_LEN[hash])) {
    throw new HemError('hpkeSendExport: length is 1..255 * Nh bytes', { code: 'invalid_arg' });
  }
  const { enc, ctx } = await hpkeSetupS('hpkeSendExport', recipient.kem, kdf, recipient.pubkey, asBytes(info), aead);
  return { enc, secret: await hpkeExportFrom(ctx, asBytes(exporterContext), length) };
}

// -- a little DER: enough to read a certificate and check who signed it -------

function derRead(buf, pos) {
  let len = buf[pos + 1];
  let hdr = 2;
  if (len & 0x80) {
    const n = len & 0x7f;
    len = 0;
    for (let i = 0; i < n; i++) len = len * 256 + buf[pos + 2 + i];
    hdr += n;
  }
  const start = pos + hdr;
  if (start + len > buf.length) throw new HemError('DER: truncated', { code: 'bad_certificate' });
  return { tag: buf[pos], content: buf.subarray(start, start + len), all: buf.subarray(pos, start + len), end: start + len };
}
function derItems(bytes) {
  const out = [];
  for (let p = 0; p < bytes.length;) { const e = derRead(bytes, p); out.push(e); p = e.end; }
  return out;
}
function oidString(b) {
  const out = [Math.floor(b[0] / 40), b[0] % 40];
  for (let i = 1, v = 0; i < b.length; i++) {
    v = v * 128 + (b[i] & 0x7f);
    if (!(b[i] & 0x80)) { out.push(v); v = 0; }
  }
  return out.join('.');
}
/** The common name of a DER Name, for showing a chain. */
function nameCN(name) {
  for (const rdn of derItems(derRead(name, 0).content)) {
    for (const atv of derItems(rdn.content)) {
      const [oid, value] = derItems(atv.content);
      if (oidString(oid.content) === '2.5.4.3') return new TextDecoder().decode(value.content);
    }
  }
  return '';
}

function parseCertificate(der) {
  const [tbs, sigAlg, sigValue] = derItems(derRead(der, 0).content);
  const t = derItems(tbs.content);
  const i = t[0].tag === 0xa0 ? 1 : 0;              // [0] version
  const [algSeq, keyBits] = derItems(t[i + 5].content);
  const alg = derItems(algSeq.content);
  return {
    der,
    tbs: tbs.all,
    sigAlg: oidString(derItems(sigAlg.content)[0].content),
    sig: sigValue.content.subarray(1),              // BIT STRING: skip the unused-bits byte
    issuer: t[i + 2].all,
    subject: t[i + 4].all,
    spki: t[i + 5].all,
    keyAlg: oidString(alg[0].content),
    keyParam: alg[1]?.tag === 0x06 ? oidString(alg[1].content) : null,
    key: keyBits.content.subarray(1),
  };
}

/** ECDSA signature: DER SEQUENCE { r, s } -> raw r || s, each `size` bytes. */
function ecdsaDerToRaw(sig, size) {
  const [r, s] = derItems(derRead(sig, 0).content).map(e => {
    let v = e.content;
    while (v.length > size && v[0] === 0) v = v.subarray(1);
    return concat(new Uint8Array(size - v.length), v);
  });
  return concat(r, s);
}

const CERT_SIG = {
  '1.2.840.10045.4.3.2': { kind: 'ECDSA', hash: 'SHA-256' },
  '1.2.840.10045.4.3.3': { kind: 'ECDSA', hash: 'SHA-384' },
  '1.2.840.10045.4.3.4': { kind: 'ECDSA', hash: 'SHA-512' },
  '1.2.840.113549.1.1.11': { kind: 'RSA', hash: 'SHA-256' },
  '1.2.840.113549.1.1.12': { kind: 'RSA', hash: 'SHA-384' },
  '1.2.840.113549.1.1.13': { kind: 'RSA', hash: 'SHA-512' },
};

/** Did `parent`'s key sign `cert`? ECDSA (P-256/384/521) or RSA PKCS#1 v1.5. */
async function certSignedBy(cert, parent) {
  const alg = CERT_SIG[cert.sigAlg];
  if (!alg) return false;
  try {
    if (alg.kind === 'ECDSA') {
      const curve = CURVE_BY_OID[parent.keyParam];
      if (!curve) return false;
      const key = await crypto.subtle.importKey('spki', parent.spki, { name: 'ECDSA', namedCurve: curve.name }, false, ['verify']);
      return await crypto.subtle.verify({ name: 'ECDSA', hash: alg.hash }, key, ecdsaDerToRaw(cert.sig, curve.size), cert.tbs);
    }
    const key = await crypto.subtle.importKey('spki', parent.spki, { name: 'RSASSA-PKCS1-v1_5', hash: alg.hash }, false, ['verify']);
    return await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, cert.sig, cert.tbs);
  } catch {
    return false;
  }
}

/** A certificate given as DER bytes, base64 DER or PEM. */
function certBytes(c) {
  if (c instanceof Uint8Array) return c;
  const s = String(c);
  const pem = /-----BEGIN CERTIFICATE-----([\s\S]+?)-----END CERTIFICATE-----/.exec(s);
  return fromB64((pem ? pem[1] : s).replace(/\s+/g, ''));
}

/**
 * The `ctx` of an ext/request: the caller's, plus what the app must ask of
 * its user (`uv=bio` / `uv=pin`), joined with ';'. 1..64 bytes of UTF-8 (API reference,
 * POST /api/auth/ext/request).
 */
function remoteCtx(ctx, need, ttl = null) {
  const parts = ctx ? [String(ctx)] : [];
  if (need != null) {
    const unknown = Object.keys(need).filter((k) => k !== 'uv');
    if (unknown.length || (need.uv != null && need.uv !== 'bio' && need.uv !== 'pin')) {
      throw new HemError(`authorizeRemote: require takes { uv: 'bio' | 'pin' }`, { code: 'invalid_arg' });
    }
    if (need.uv) parts.push(`uv=${need.uv}`);
  }
  if (ttl != null) {
    if (!Number.isInteger(ttl) || ttl < 60 || ttl > 43_200) {
      throw new HemError('authorizeRemote: ttl is a whole number of seconds, 60..43200', { code: 'invalid_arg' });
    }
    parts.push(`ttl=${ttl}`);
  }
  const out = parts.join(';');
  if (!inUtf8Len(out, 0, LIMITS.tokenCtx14)) throw new HemError(`authorizeRemote: ctx is at most ${LIMITS.tokenCtx14} bytes of UTF-8 (${LIMITS.tokenCtx} before firmware 1.4)`, { code: 'invalid_arg' });
  return out || null;
}

/**
 * The ctx object of the phone login on firmware 1.4: the caller's object, or a
 * text as its label `l`, with `require.uv` as `uv` and `ttl` as `t`. tokenCtx()
 * checks the values; a key given twice with two values is refused here.
 */
function remoteObject(ctx, need, ttl) {
  const out = ctx === null || ctx === undefined ? {} : typeof ctx === 'object' ? { ...ctx } : { l: String(ctx) };
  if (need != null) {
    const unknown = Object.keys(need).filter((k) => k !== 'uv');
    if (unknown.length) throw new HemError(`authorizeRemote: require takes { uv: 'bio' | 'pin' }`, { code: 'invalid_arg' });
  }
  const add = (k, v) => {
    if (v === undefined || v === null) return;
    if (out[k] !== undefined && out[k] !== v) throw new HemError(`authorizeRemote: ctx.${k} and the option for it disagree`, { code: 'invalid_arg' });
    out[k] = v;
  };
  add('uv', need?.uv);
  add('t', ttl);
  return out;
}

/**
 * The `auth` block of an attestation (DEV-511, API reference
 * POST /api/system/config/attestation): v 1, iat, age (s since the login
 * started), mth 'pwd' | 'ext', akid (ext only: the authenticator's KID, hex),
 * actx (ext only, an object), org (the login's Origin), tts (bool).
 */
function authBlockValid(a) {
  if (!a || typeof a !== 'object' || Array.isArray(a)) return false;
  if (a.v !== 1 || !Number.isInteger(a.iat) || !Number.isInteger(a.age) || a.age < 0) return false;
  if (a.mth !== 'pwd' && a.mth !== 'ext') return false;
  if (typeof a.tts !== 'boolean') return false;
  if (a.org !== undefined && typeof a.org !== 'string') return false;
  if (a.actx !== undefined && (!a.actx || typeof a.actx !== 'object' || Array.isArray(a.actx))) return false;
  // FW 1.4 (DEV-552): ctx a text or an object, exp the token's end, left its uses
  if (a.ctx !== undefined && typeof a.ctx !== 'string' && (!a.ctx || typeof a.ctx !== 'object' || Array.isArray(a.ctx))) return false;
  if (a.exp !== undefined && !Number.isInteger(a.exp)) return false;
  if (a.left !== undefined && !(Number.isInteger(a.left) && a.left >= 0)) return false;
  if (a.mth === 'ext') return typeof a.akid === 'string' && /^([0-9a-f]{32}|[0-9a-f]{40})$/i.test(a.akid);
  return a.akid === undefined && a.actx === undefined;
}

/** The attestation JWT as text: the bare token, or the device's {"attestation": "..."} reply. */
function attestationText(jwt) {
  if (jwt && typeof jwt === 'object') return String(jwt.attestation ?? '');
  const s = String(jwt ?? '').trim();
  if (s.startsWith('{')) { try { return String(JSON.parse(s).attestation ?? ''); } catch { return ''; } }
  return s;
}

const UUID4 = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

class Attest {
  #url;
  #debug;
  #cas = null;

  /**
   * @param {string} [url='https://attest.encedo.com']
   * @param {object} [opts]
   * @param {boolean} [opts.debug=false]
   */
  constructor(url = ATTEST_ISS, { debug = false } = {}) {
    this.#url = url.replace(/\/+$/, '');
    this.#debug = debug;
  }

  get url() { return this.#url; }

  #req(method, path, body = null) {
    return httpRequest(method, `${this.#url}${path}`, { body, debug: this.#debug, tag: 'Attest' });
  }

  /**
   * A fresh challenge for HEM.attest(), checked here (level 1, no network): a
   * 32-byte nonce, and for a PoP what the verifier side needs. Pass `request`
   * to hem.attest() and keep `state` for verify() - the verifier's secrets in
   * it are non-extractable CryptoKeys (secp256k1: a closure).
   *
   * PoP methods (API reference, "PoP method by key type"):
   * - 'sig': keys that sign - NIST and secp256k1 with ExDSA, Ed25519, Ed448,
   *   ML-DSA. Needs no `type`: verify() reads it from the token.
   * - 'ecdh': keys that agree - SECP256R1/384R1/521R1/256K1 with ECDH,
   *   CURVE25519, CURVE448. `type` = the key's type.
   * - 'kem': ML-KEM keys (MLKEM512/768/1024). `type` and `pubkey`.
   * - 'hpke': keys with the HPKE mode - SECP256R1/384R1/521R1, CURVE25519,
   *   CURVE448, MLKEM512/768/1024. `type` and `pubkey`.
   * `pubkey` is the key's public key as the HEM gives it
   * (getKeyPublicInfo().pubkey, key.pubkey.primary of an earlier attestation):
   * NIST compressed, X25519 / X448 raw, ML-KEM encoded.
   *
   * X448 / ML-KEM need them in WebCrypto: Node 24.7+ has both, browsers
   * neither (2026-12) - there this throws HemError 'unsupported'; use
   * attest.challenge() instead, attest.encedo.com checks every PoP.
   *
   * @param {object} args
   * @param {string} args.aud  Who is asking, 1..64 printable ASCII
   * @param {string} [args.kid]  A key to attest along with the device
   * @param {boolean} [args.includeMetadata=false]  Its label and description too
   * @param {'sig'|'ecdh'|'kem'|'hpke'|null} [args.pop]
   * @param {string} [args.type]  The key's type, for 'ecdh', 'kem', 'hpke'
   * @param {Uint8Array} [args.pubkey]  The key's public key, for 'kem', 'hpke'
   * @param {string} [args.curve]  The older name of `type` (for 'ecdh')
   * @param {string[]} [args.scope]  Firmware 1.4: only these blocks in the token (see HEM.attest)
   * @returns {Promise<{request: object, state: object}>}
   */
  static async prepare({ aud, kid = null, includeMetadata = false, pop = null, type = null, pubkey = null, curve = null, scope = null } = {}) {
    if (!aud) throw new HemError('prepare: aud is required', { code: 'invalid_arg' });
    if (pop && !kid) throw new HemError('prepare: a proof of possession needs a kid', { code: 'invalid_arg' });
    if (pop && !['sig', 'ecdh', 'kem', 'hpke'].includes(pop)) throw new HemError(`prepare: pop is 'sig', 'ecdh', 'kem' or 'hpke', got ${pop}`, { code: 'invalid_arg' });
    if (type && curve && type !== curve) throw new HemError('prepare: type and curve differ (curve is the older name of type)', { code: 'invalid_arg' });
    type = type ?? curve;
    if (pop && pop !== 'sig' && !POP_TYPES[pop].includes(type)) {
      throw new HemError(`prepare: a '${pop}' PoP needs type ${POP_TYPES[pop].join(', ')}, got ${type}`, { code: 'invalid_arg' });
    }
    if ((pop === 'kem' || pop === 'hpke') && !(pubkey instanceof Uint8Array)) {
      throw new HemError(`prepare: a '${pop}' PoP needs the key's pubkey (Uint8Array, as the HEM gives it)`, { code: 'invalid_arg' });
    }
    const nonce = crypto.getRandomValues(new Uint8Array(32));
    const request = { nonce, aud };
    const state = { aud, nonce, kid: kid?.toLowerCase() ?? null, pop };
    if (kid) request.kid = kid;
    if (includeMetadata) request.includeMetadata = true;
    const sc = checkAttestScope('prepare', scope, kid);   // FW 1.4 (DEV-542)
    if (sc) request.scope = sc;
    const audBytes = strToBytes(aud);
    if (pop === 'sig') {
      request.popArgs = {};
    } else if (pop === 'ecdh') {
      const { pub, priv } = await ecdhEphemeral('prepare', type);
      Object.assign(state, { type, curve: type, ephPriv: priv, ephPub: pub });
      request.popArgs = { verifierEphPub: pub };
    } else if (pop === 'kem') {
      // KEM-MAC: we encapsulate to the key; only its holder decapsulates the
      // secret the MAC key comes from. All of it is known now, so only the MAC key is kept.
      const pub = new Uint8Array(pubkey);
      const { ss, ct } = await mlkemEncap('prepare', MLKEM_ALG[type], pub);
      const info = concat(canonField(strToBytes(POP_KEM)), canonField(audBytes), canonField(pub));
      const macKey = await popMacKey(ss, nonce, info);
      ss.fill(0);
      Object.assign(state, { type, pubkey: pub, macKey, ctHash: await sha256(ct) });
      request.popArgs = { ciphertext: ct };
    } else if (pop === 'hpke') {
      // HPKE export: we are the sender, the key the recipient; info binds aud,
      // the key (HPKE form: NIST uncompressed) and the nonce.
      const pub = new Uint8Array(pubkey);
      let pk;
      try { pk = NIST_CURVES[type] ? uncompressPoint(NIST_CURVES[type], pub) : pub; } catch { throw new HemError(`prepare: not a ${type} public key`, { code: 'invalid_arg' }); }
      const info = concat(canonField(strToBytes(POP_HPKE)), canonField(audBytes), canonField(pk), canonField(nonce));
      const { enc, ctx } = await hpkeSetupS('prepare', HPKE_KEM_OF_TYPE[type], null, pk, info);
      Object.assign(state, { type, pubkey: pub, hpke: ctx });
      request.popArgs = { enc };
    }
    return { request, state };
  }

  /**
   * Level 1: check an attestation token on its own - no network. Without
   * `state` the token is checked for itself (signature, kid, issuer, shape);
   * with the state from prepare() also that it answers that challenge (aud,
   * nonce, the key - for 'kem' / 'hpke' also its public key - and its proof of
   * possession).
   *
   * `ok` is false when any check failed (`failed` names them) - also when a
   * requested PoP could not be checked here ('pop_unsupported': a signature
   * of Ed448 or ML-DSA where the runtime's WebCrypto lacks them - browsers;
   * attest.challenge() / validate() check those). `expired` (past `exp` +
   * leeway) is reported, not failed: the nonce already binds a token to its
   * request. `point` is the device key (04 || x || y) for verifyDevice();
   * `skid` is what the manufacturer's registry is keyed by.
   *
   * @param {string|{attestation: string}} jwt  The token, or the device's reply
   * @param {object|null} [state]  From prepare()
   * The login context (FW 1.3, DEV-511): a token sent with the request makes
   * the device add an `auth` block - how the token behind the request was
   * obtained, signed by the device like the rest. `auth` in the result is that
   * block read out (null without one); a malformed block fails 'auth'.
   * `requireAuth`, `org` (the Origin the login must have come from, compared
   * exactly) and `maxAge` (seconds since the login started) turn it into
   * checks: 'auth', 'org', 'age'. `actx` is what the authenticator app
   * declared - signed by the app, copied by the device, not interpreted by it.
   *
   * @param {object} [opts]
   * @param {number} [opts.now]  Unix seconds; default the local clock
   * @param {number} [opts.leeway=300]
   * @param {boolean} [opts.requireAuth=false]  Fail 'auth' when the block is absent
   * @param {string} [opts.org]  Fail 'org' unless the login came from this Origin
   * @param {number} [opts.maxAge]  Fail 'age' when the login started longer ago (s)
   * @returns {Promise<{ok: boolean, failed: string[], expired: boolean, skid: string|null,
   *          skid256: string|null, point: Uint8Array|null, header: object|null, claims: object|null,
   *          pop: {method: 'signature'|'mac'|'export'|null, result: 'ok'|'fail'|'unsupported'|'none'},
   *          auth: {method: 'pwd'|'ext', iat: number, age: number, authTime: number, org: string|null,
   *          actx: object|null, akid: string|null, trustedTime: boolean}|null}>}
   */
  static async verify(jwt, state = null, { now = Math.floor(Date.now() / 1000), leeway = 300, requireAuth = false, org = null, maxAge = null } = {}) {
    const r = { ok: false, failed: [], expired: false, skid: null, skid256: null, point: null, header: null, claims: null, pop: { method: null, result: 'none' }, auth: null, scope: null };
    const check = (name, pass) => { if (!pass) r.failed.push(name); return pass; };
    const parts = attestationText(jwt).split('.');
    if (!check('format', parts.length === 3)) return r;
    try {
      r.header = JSON.parse(new TextDecoder().decode(fromB64(parts[0])));
      r.claims = JSON.parse(new TextDecoder().decode(fromB64(parts[1])));
    } catch { check('format', false); return r; }
    const h = r.header, c = r.claims;

    // The device key: header jwk, kid = its hash, ES256 over header.body.
    check('alg', h.alg === 'ES256');
    check('typ', h.typ === ATTEST_TYP);
    const x = h.jwk?.x ? fromB64(h.jwk.x) : null, y = h.jwk?.y ? fromB64(h.jwk.y) : null;
    if (!check('jwk', h.jwk?.kty === 'EC' && h.jwk?.crv === 'P-256' && x?.length === 32 && y?.length === 32)) return r;
    r.point = concat([0x04], x, y);
    r.skid = toHex(new Uint8Array(await crypto.subtle.digest('SHA-1', r.point)));
    r.skid256 = toHex(await sha256(r.point));
    check('kid', [r.skid, r.skid256].includes(String(h.kid ?? '').toLowerCase()));
    const devKey = await crypto.subtle.importKey('raw', r.point, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
    const sig = fromB64(parts[2]);
    check('signature', sig.length === 64 && await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, devKey, sig, strToBytes(`${parts[0]}.${parts[1]}`)));

    // The claims.
    check('iss', c.iss === ATTEST_ISS);
    check('times', Number.isInteger(c.iat) && Number.isInteger(c.exp) && c.iat < c.exp);
    r.expired = Number.isInteger(c.exp) && now > c.exp + leeway;
    check('jti', UUID4.test(String(c.jti ?? '')));
    // FW 1.4 (DEV-542): a token limited by `scope` carries only the blocks named there - the device
    // block whole, its assurance alone, or none
    const scoped = Array.isArray(c.scope) ? c.scope : null;
    r.scope = scoped ? [...scoped] : null;
    if (!scoped || scoped.includes('device')) check('device', typeof c.device?.hwv === 'string' && typeof c.device?.fwv === 'string');
    else if (scoped.includes('assurance')) check('device', c.device !== undefined && c.device !== null && typeof c.device === 'object' && 'assurance' in c.device);
    if (scoped) check('scope', scoped.every((x) => ATTEST_SCOPES.includes(x)) && (!scoped.includes('key') || c.key !== undefined) && (!scoped.includes('host') || c.host !== undefined));
    if (state) {
      check('aud', c.aud === state.aud);
      check('nonce', typeof c.nonce === 'string' && bytesEqual(fromB64(c.nonce), state.nonce));
    }
    if (state?.kid) {
      // 'kem' / 'hpke': the PoP was made for the public key we were given - the token must name that one
      const pub = b64OrNull(c.key?.pubkey?.primary);
      check('key', c.key?.kid?.toLowerCase() === state.kid && (!state.pubkey || (pub !== null && bytesEqual(pub, state.pubkey))));
      if (state.pop) await Attest.#checkPop(r, c, state, check);
    }
    if (c.auth !== undefined) {
      if (check('auth', authBlockValid(c.auth))) {
        const a = c.auth;
        r.auth = { method: a.mth, iat: a.iat, age: a.age, authTime: c.iat - a.age, org: a.org ?? null,
          actx: a.actx ?? null, akid: a.akid ? a.akid.toLowerCase() : null, trustedTime: a.tts,
          // FW 1.4 (DEV-552): what the token was asked for (a text or an object), its end, its uses left
          ctx: a.ctx ?? null, exp: a.exp ?? null, left: a.left ?? null };
      }
    } else if (requireAuth) check('auth', false);
    if (org != null) check('org', r.auth?.org === org);
    if (maxAge != null) check('age', r.auth != null && r.auth.age <= maxAge);
    r.ok = r.failed.length === 0;
    return r;
  }

  static async #checkPop(r, c, state, check) {
    const pub = b64OrNull(c.key?.pubkey?.primary);
    const aud = strToBytes(state.aud);
    const done = (result) => {
      r.pop.result = result;
      if (result === 'unsupported') check('pop_unsupported', false);
      else check('pop', result === 'ok');
    };
    if (state.pop === 'sig') {
      r.pop.method = 'signature';
      const sig = b64OrNull(c.pop?.signature);
      if (!sig || !pub) return done('fail');
      const msg = concat(canonField(strToBytes(POP_SIG)), canonField(aud), canonField(pub), canonField(state.nonce));
      return done(await sigPopResult(c.key?.type, pub, sig, msg));
    }
    if (state.pop === 'hpke') {
      // HPKE export: only the holder of the key opens our enc and exports the same secret.
      r.pop.method = 'export';
      const exp = b64OrNull(c.pop?.export);
      if (exp?.length !== 32 || !pub) return done('fail');
      return done(bytesEqual(await hpkeExportFrom(state.hpke, strToBytes('pop'), 32), exp) ? 'ok' : 'fail');
    }
    // ECDH-MAC / KEM-MAC: a secret only the key's holder can share with us; the
    // MAC under a key derived from it proves the HEM holds the private half.
    r.pop.method = 'mac';
    const mac = b64OrNull(c.pop?.mac);
    if (mac?.length !== 32 || !pub) return done('fail');
    let macKey, info, last;
    if (state.pop === 'kem') {
      info = concat(canonField(strToBytes(POP_KEM)), canonField(aud), canonField(state.pubkey));
      macKey = state.macKey;
      last = state.ctHash;
    } else {
      let ss;
      try { ss = await ecdhAgree(state.type ?? state.curve, state.ephPriv, pub); } catch { return done('fail'); }
      info = concat(canonField(strToBytes(POP_ECDH)), canonField(aud), canonField(pub));
      macKey = await popMacKey(ss, state.nonce, info);
      ss.fill(0);
      last = state.ephPub;
    }
    const want = await hmac('SHA-256', macKey, concat(info, canonField(state.nonce), canonField(last)));
    done(bytesEqual(want, mac) ? 'ok' : 'fail');
  }

  /**
   * Level 1_ext: the device certificate carries the attested key, is issued
   * by a device CA (Custody CA or EPA Custody CA, their SHA-256 pinned) and
   * chains to the Encedo Root CA (its SHA-256 pinned). `point` is verify()'s
   * `point`. The CA certificates come from pki() unless passed in `cas` (PEM,
   * base64 DER or bytes) - so after one fetch this runs offline. Certificate
   * dates and revocation are not checked here (see the note above the class).
   * A certificate from another branch of the root (the Encedo Signer CA) is
   * `not_device`, even for the same key.
   *
   * @param {Uint8Array} point  The device key, 04 || x || y
   * @param {string|Uint8Array} crt  `crt` of HEM.getAttestation() (base64 DER), PEM or bytes
   * @param {object} [opts]
   * @param {Array<string|Uint8Array>} [opts.cas]
   * @param {string} [opts.rootSha256=ENCEDO_ROOT_SHA256]
   * @param {string[]} [opts.deviceCaSha256=ENCEDO_DEVICE_CA_SHA256]  The CAs allowed to issue the device certificate
   * @returns {Promise<{ok: boolean, chain: string[], reason?: 'certificate'|'key'|'issuer'|'signature'|'not_device'|'root'}>}
   *          `chain`: the common names from the device up to the root
   */
  async verifyDevice(point, crt, { cas = null, rootSha256 = ENCEDO_ROOT_SHA256, deviceCaSha256 = ENCEDO_DEVICE_CA_SHA256 } = {}) {
    let cert;
    try { cert = parseCertificate(certBytes(crt)); } catch { return { ok: false, chain: [], reason: 'certificate' }; }
    const chain = [nameCN(cert.subject)];
    let key = null;
    try { if (cert.keyAlg === '1.2.840.10045.2.1' && cert.keyParam === NIST_CURVES.SECP256R1.oid) key = uncompressPoint(NIST_CURVES.SECP256R1, cert.key); } catch { /* not a point: 'key' */ }
    if (!key || !point || !bytesEqual(key, point)) return { ok: false, chain, reason: 'key' };

    const pool = (cas ?? (await this.pki()).map(e => e.pem)).map(c => parseCertificate(certBytes(c)));
    for (let depth = 0; depth < 6; depth++) {
      const parent = pool.find(p => bytesEqual(p.subject, cert.issuer));
      if (!parent) return { ok: false, chain, reason: 'issuer' };
      if (!await certSignedBy(cert, parent)) return { ok: false, chain, reason: 'signature' };
      // the device certificate itself must come from a device CA, not from another branch of the root
      if (depth === 0 && !deviceCaSha256.includes(toHex(await sha256(parent.der)))) return { ok: false, chain, reason: 'not_device' };
      if (parent === cert) {
        // Self-signed: the end of the chain, and it must be the pinned root.
        const fp = toHex(await sha256(parent.der));
        return fp === rootSha256 ? { ok: true, chain } : { ok: false, chain, reason: 'root' };
      }
      chain.push(nameCN(parent.subject));
      cert = parent;
    }
    return { ok: false, chain, reason: 'issuer' };
  }

  /**
   * Level 2 with a challenge: attest.encedo.com makes the request for the HEM
   * and keeps the verifier's secret, so it checks every PoP - also those this
   * runtime cannot (X448, ML-KEM, HPKE in a browser) - and is a third party
   * both sides trust. Pass `request` to hem.attest() (it is in the form
   * prepare() gives: nonce and popArgs as bytes; set `includeMetadata` on it
   * if wanted), then the JWT and `challenge` to validate().
   *
   * `type` for 'ecdh', 'kem', 'hpke' and `pubkey` (as the HEM gives it, see
   * prepare()) for 'kem', 'hpke'. `bind`: 1..64 bytes of the caller's (a
   * WireGuard public key, say) bound into the nonce - only attest.encedo.com
   * can recompute it, and validate() echoes it. A challenge lives 300 s and is
   * used once. The service limits challenges per IP (http_429) and open ones
   * altogether (http_503, `busy`).
   *
   * @param {object} args
   * @param {string} args.aud  Who is asking, 1..64 printable ASCII
   * @param {string} [args.kid]  The key to attest (needed for a PoP)
   * @param {'sig'|'ecdh'|'kem'|'hpke'|null} [args.pop]
   * @param {string} [args.type]
   * @param {Uint8Array} [args.pubkey]
   * @param {Uint8Array} [args.bind]
   * @param {boolean} [args.includeMetadata=false]  Copied into `request`; not sent to attest
   * @returns {Promise<{challenge: string, expires: number, request: {nonce: Uint8Array, aud: string,
   *          kid?: string, includeMetadata?: boolean, popArgs?: object}}>}
   */
  async challenge({ aud, kid = null, pop = null, type = null, pubkey = null, bind = null, includeMetadata = false } = {}) {
    if (typeof aud !== 'string' || !/^[\x20-\x7e]{1,64}$/.test(aud)) throw new HemError('challenge: aud is 1..64 printable ASCII', { code: 'invalid_arg' });
    if (kid !== null && !KID_RE.test(String(kid))) throw new HemError('challenge: kid is 32 hex characters', { code: 'invalid_arg' });
    if (pop && !kid) throw new HemError('challenge: a proof of possession needs a kid', { code: 'invalid_arg' });
    if (pop && !['sig', 'ecdh', 'kem', 'hpke'].includes(pop)) throw new HemError(`challenge: pop is 'sig', 'ecdh', 'kem' or 'hpke', got ${pop}`, { code: 'invalid_arg' });
    if (pop && pop !== 'sig' && !POP_TYPES[pop].includes(type)) {
      throw new HemError(`challenge: a '${pop}' PoP needs type ${POP_TYPES[pop].join(', ')}, got ${type}`, { code: 'invalid_arg' });
    }
    if ((pop === 'kem' || pop === 'hpke') && !(pubkey instanceof Uint8Array && pubkey.length)) {
      throw new HemError(`challenge: a '${pop}' PoP needs the key's pubkey (Uint8Array)`, { code: 'invalid_arg' });
    }
    if (bind !== null && !(bind instanceof Uint8Array && bind.length >= 1 && bind.length <= 64)) {
      throw new HemError('challenge: bind is 1..64 bytes', { code: 'invalid_arg' });
    }
    const body = { aud };
    if (kid) body.kid = kid;
    if (pop) body.pop = pop;
    if (pop && pop !== 'sig') body.type = type;
    if (pop === 'kem' || pop === 'hpke') body.pubkey = toB64(pubkey);
    if (bind) body.bind = toB64(bind);
    const ret = await this.#req('POST', '/v1/device/challenge', body);
    const w = ret?.request;
    if (typeof ret?.challenge !== 'string' || typeof w?.nonce !== 'string') {
      throw new HemError('No challenge in the answer', { code: 'attest_error', data: ret });
    }
    // the request as hem.attest() takes it (prepare()'s form): bytes, camelCase
    const request = { nonce: fromB64(w.nonce), aud: w.aud ?? aud };
    if (w.kid) request.kid = w.kid;
    if (includeMetadata) request.includeMetadata = true;
    if (w.pop_args) {
      const a = w.pop_args;
      request.popArgs = {};
      if (a.verifier_eph_pub) request.popArgs.verifierEphPub = fromB64(a.verifier_eph_pub);
      if (a.ciphertext) request.popArgs.ciphertext = fromB64(a.ciphertext);
      if (a.enc) request.popArgs.enc = fromB64(a.enc);
    }
    return { challenge: ret.challenge, expires: ret.expires, request };
  }

  /**
   * Level 2: attest.encedo.com checks the token and the device - with `crt`
   * the certificate (chain, revocation lists, its key = the token's), without
   * it its registry of issued certificates. It says only the verdict.
   *
   * With `challenge` (from challenge()) it also checks that the token answers
   * it: nonce, aud, the key asked for, its PoP of the method asked for (for
   * 'kem' / 'hpke' made for the pubkey given). The challenge is used up by
   * this call whatever the verdict; an unknown, expired or used one gives
   * `{status: 'invalid', challenge: 'unknown'}`. Freshness then comes from the
   * challenge, so a token past its `exp` (a device clock not set) stays valid,
   * `expired` only reports it. Extra fields, with a challenge only: `pop`
   * (which PoP was checked: 'signature' | 'mac' | 'export' | 'none'), `skid`
   * (hex SHA-1 of the device key), `key` ({kid, type, pubkey (base64)} when
   * the token has a key block), `bind` (base64, when the challenge had one).
   *
   * @param {string|{attestation: string}} jwt
   * @param {object} [opts]
   * @param {string|Uint8Array} [opts.crt]  The device certificate
   * @param {string} [opts.challenge]  challenge()'s `challenge`, 32 hex
   * @returns {Promise<{status: 'valid'|'valid_unverified'|'invalid', expired?: boolean, challenge?: 'unknown',
   *          pop?: 'signature'|'mac'|'export'|'none', skid?: string, key?: {kid: string, type: string, pubkey: string},
   *          bind?: string}>}
   */
  async validate(jwt, { crt = null, challenge = null } = {}) {
    if (challenge !== null && !/^[0-9a-f]{32}$/i.test(String(challenge))) throw new HemError('validate: challenge is 32 hex characters', { code: 'invalid_arg' });
    const body = { jwt: attestationText(jwt) };
    if (crt) body.crt = crt instanceof Uint8Array ? toB64(crt) : crt;
    if (challenge) body.challenge = challenge;
    return this.#req('POST', '/v1/device/validate', body);
  }

  /**
   * Does Encedo know this device key (an issued, not revoked certificate)?
   * Only the SKID leaves the caller.
   *
   * @param {string} skid  verify()'s `skid` (SHA-1, 40 hex) or `skid256` (64 hex)
   * @returns {Promise<boolean>}
   */
  async skidKnown(skid) {
    if (!/^([0-9a-f]{40}|[0-9a-f]{64})$/i.test(skid)) throw new HemError('skidKnown: 40 or 64 hex characters', { code: 'invalid_arg' });
    return (await this.#req('GET', `/v1/device/skid/${skid.toLowerCase()}`))?.known === true;
  }

  /**
   * The Encedo CA certificates (root, attestation, custody), fetched once and
   * kept. Trust comes from the pinned root fingerprint, not from where they
   * were fetched.
   *
   * @returns {Promise<Array<{subject: string, issuer: string, not_after: number, sha256: string, pem: string}>>}
   */
  async pki() {
    if (!this.#cas) this.#cas = (await this.#req('GET', '/v1/device/pki'))?.certificates ?? [];
    return this.#cas;
  }
}

export { Attest, BIP39_WORDS, Broker, ENCEDO_DEVICE_CA_SHA256, ENCEDO_ROOT_SHA256, HEM, HemError, REQUIRED_SCOPES, entropyToMnemonic, generateMnemonic, hpkeSendExport, jwtParse, messageHash, mnemonicToEntropy, pairingCode, parseSignLogEntry, validateMnemonic, verifyLog, verifyLoggerKey };
//# sourceMappingURL=hem-sdk.browser.js.map

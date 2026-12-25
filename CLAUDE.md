# CLAUDE.md — hem-sdk-js

Context and conventions for AI agents (Claude Code) working on this repo.

## What this is

`hem-sdk-js` is a dependency-free JavaScript client for the Encedo **HEM**
hardware security device. It runs unchanged in the browser (Web Crypto +
`fetch`) and in Node.js. Private key material never leaves the device.

This repo is the **single source of truth** for the SDK. The same files are
copied (manually, whole-folder) into other projects: `encedo-meet`,
`encedo-pgp`. `encedo-oidc` and `encedo-chat` take it as a **git submodule**
(`hem-sdk-js/`) and serve `hem-sdk.browser.js`. **Always make SDK changes
here**, never in a downstream copy.

## Layout

| File | Role | Edit? |
|------|------|-------|
| `hem-sdk.js` | ES module source — the only hand-written code | ✅ edit here |
| `hem-sdk.browser.js` + `.js.map` | Rollup output | ❌ generated — never edit |
| `hem-sdk.browser.d.ts` | TypeScript declarations | ✅ keep in sync by hand |
| `rollup.browser.config.js` | Browser build config | rarely |
| `rollup.mini.config.js` | A project's stripped build: only the HEM methods it lists (+ what they call) | rarely |
| `README.md` | High-level overview | keep current |
| `EXAMPLES.md` | Commented usage per operation | keep current |

## Architecture

- Three classes, `HEM` (the device), `Broker` (the backend at
  api.encedo.com) and `Attest` (attestation: the token checked here, the
  device certificate chain, and attest.encedo.com - a separate service from
  the broker, so every call to it lives in `Attest`), plus `HemError`, plus
  the exported helpers `verifyLog` and `jwtParse`. **Every call to api.encedo.com lives in `Broker`, one method per
  endpoint.** `HEM` holds one (`hem.broker`, built from `opts.broker`, a URL or
  an instance) and composes broker calls with device calls in the multi-step
  flows (`hemCheckin`, `authorizeRemote`, `registerExtAuth`, `listExtAuth`,
  `provision`, `registerDomain`). A device behind an air gap never needs the
  broker: keep it that way — no device-only method may call it.
- Private fields/methods use `#` (true private). Public methods are thin
  wrappers over the transport.
- `httpRequest(method, url, opts)` — the single HTTP entry point, module-level,
  shared by both classes; `HEM.#req` and `Broker.#req` are one-line wrappers
  that add the base URL, the debug flag and a log tag.
  - Default: JSON request (`application/json`, body `JSON.stringify`d).
  - `opts = { binary: true, filename }` → `application/octet-stream` upload of
    a raw `Uint8Array` (used by firmware/UI upgrade).
  - `opts = { timeoutMs, signal }` → the request is **cancelled**, not merely
    stopped being awaited. This matters more than it looks: the alternative a
    caller reaches for is racing the promise against a timer, which leaves the
    HTTP request running — a page polling an absent device that way accumulates
    one open connection per attempt, and they all land at once when the device
    appears. `AbortSignal.timeout` becomes `code: 'timeout'` and an external
    abort `code: 'aborted'`, so a caller can tell "cancelled" from "unreachable".
    Honoured on **both** transports (`fetch` and `#reqNode`), or the same call
    would be cancellable in a browser and not in Node.
  - Only `getVersion` / `getStatus` expose it so far — they are what a login
    screen probes with. Any other method needs one more parameter, no new
    machinery.
  - `opts = { onProgress }` → the request goes through `XMLHttpRequest`
    (browser only), the one transport with upload progress events. Used by
    `uploadFirmware` / `uploadUi`.
  - `opts = { bytes: true }` → the body comes back as a `Uint8Array`
    (`Broker.download`). `opts = { withStatus: true }` → `{ status, headers,
    data }`, so a poll can tell 202 "pending" from 200 "done".
  - Cancellation is uniform: an aborted request, an aborted poll and an aborted
    wait all reject with `HemError` code `aborted` (not a DOMException).
  - In Node.js every request goes through `requestNode` (`https.request`, a
    connection of its own, an explicit `Content-Length`). `undici` (the
    built-in fetch) sends bodies chunked, which the device answers with 411,
    and pools connections: the device closes some after the answer while
    saying keep-alive (a log file, a 409), and the next request on that
    socket failed as `network` - seen on a PPA, 2026-11-06.
  - Non-2xx responses throw `HemError`.
- Auth crypto helpers (module-level): `x25519*`, `toB64`/`toB64url`/`fromB64`,
  `strToBytes`, `jwtParse`, `sessionHmacKey`. eJWT building is `#buildEjwt`
  (signs with an HMAC CryptoKey); password→X25519 key derivation is
  `#deriveX25519` (PBKDF2-SHA256, 600 000 iterations).
- Caches: `#tokenCache` (scoped JWTs, auto-purged on expiry), `#sessionKey`
  (DEV-532: the remembered password as K_s = X25519(user_sk, spk), a
  non-extractable HMAC key bound to `eid` + `spk`, i.e. one device boot, plus
  the optional `keyCacheTtl` deadline; never the X25519 private key).
  `clearCache()` / `clearKeys()` drop them. DEV-535: `REQUIRED_SCOPES` (method
  -> accepted scopes, the first is asked for) and `#auto` let a method run
  without a token. A token leaves the cache at its exp or when the device
  refuses it (401), that one alone, never the whole cache (owner,
  2026-12-25); `#req` drops it and renews a picked one once (`#picked`,
  `#renewed`). A new `spk` in a login challenge (`#seeSpk`) drops only the
  remembered K_s, bound to one spk: firmware 1.4 rotates spk every 12 h and
  its tokens live on (DEV-533). No uptime heuristics (owner, 2026-11-25).
  A token with ctx.u or ctx.h is never cached (FW 1.4).
- Firmware 1.4: `firmware()` reads the version once (`getVersion()`
  refreshes it, an install clears it); `#needs('1.4.0', what)` throws
  `fw_unsupported` before a request carrying an option 1.3 would ignore
  (owner, 2026-12-25: never a silent fallback). `tokenCtx()` checks a ctx,
  text or object, whole. `authorizeMaster` and
  `setUserPassword` never read or write `#sessionKey`.
- Password / master login, `initialize` and `setUserPassword` against an
  `http://` base URL throw `plain_http_login` unless
  `new HEM(url, { allowPlainHttpLogin: true })` - plain http is a service mode.

## One line, no branches

The SDK is shared, so it has a single line of history: `main`. Work goes there
and goes out to every project that uses it. A change that breaks a consumer is
allowed — see the table below for who calls what — but it is written down in
[MIGRATION.md](MIGRATION.md) with what a project has to do about it, in the
same commit that makes it.

## Downstream compatibility (checked 2026-09-03)

The SDK is copied into live products, so the public surface only grows.
What each consumer relies on today, from reading their code:

| Consumer | Uses | Load-bearing behaviour |
|---|---|---|
| `encedo-oidc` (git submodule, serves `hem-sdk.browser.js` at `/hem-sdk.js`; current since 2026-09-20) | `hemCheckin`, `authorizePassword`, `authorizeRemote` (with `signal` in signin.js), `searchKeys`, `exdsaSign`, `getPubKey`, `getAttestation`, `createKeyPair` | `err instanceof HemError && err.code === 'http_401'` |
| `chat/encedo-chat` (1453-line copy) | `hemCheckin`, `authorizePassword`, `searchKeys`, `getPubKey`, `createKeyPair`, `ecdh`, `updateKey`, `deleteKey`, `getVersion({timeoutMs})`, `getStatus({timeoutMs})` | `e.code === 'timeout' \|\| e.code === 'aborted'` |
| `encedo-pgp` (current copy) | `hemCheckin`, `authorizePassword`, `searchKeys`, `createKeyPair`, `getPubKey`, `importPublicKey`, `exdsaSignBytes`, `exdsaVerify`, `ecdh` | binary in / binary out |
| `encedo-meet` (713-line copy under `src/vendor`) | `authorizePassword`, `hemCheckin`, `authorizeRemote` | — |
| `www` kit pages | `hemCheckin`, `authorizePassword`, `createKeyPair` | — |
| `encedo-manager` v2 | everything above plus `Broker`, `listExtAuth`, `deleteExtAuth`, `hasExtAuth`, `registerDomain`, `verifyLog`, upload `onProgress` (not `provision` - checked 2026-11-15, nothing in `manager/app` calls it) | `hemCheckin()` resolving to the step-3 object |

The table is a map of blast radius, not a freeze. Breaking changes are allowed
(decided 2026-09-03) — the rule is that a change which breaks a row is made
together with the fix in that project, in the same sitting, and the table is
updated. What the SDK must not do is break a consumer silently.

**Firmware 1.3 (2026-11-06).** The SDK is brought to the 1.3 API in one
line of work, without compatibility with older firmware (it is retired with
1.3). The owner's decision for this pass: the Manager is fixed in the same
sitting, the other consumers in a second pass once the SDK is done; they keep
their copies / submodule pointers until then. [MIGRATION.md](MIGRATION.md),
section "Firmware 1.3", lists what each has to change. Rows touched so far:
`encedo-oidc` (`searchKeys`, `getPubKey`, `createKeyPair`, `exdsaSign` - its
`ctx`), `encedo-chat`
(`searchKeys`, `getPubKey`, `createKeyPair`, `updateKey`, `ecdh`), `encedo-pgp`
(`searchKeys`, `getPubKey`, `createKeyPair`, `importPublicKey`, `exdsaSignBytes`,
`exdsaVerify`, `ecdh`),
`encedo-meet` (`authorizeRemote` `expSeconds`), `www` (`createKeyPair`).
The 2026-11-07 rule (optional values and peers in the options; MIGRATION.md
"One rule for every signature") touches `authorizePassword` / `authorizeMaster`
with an `expSeconds` (Manager), `exdsaSign` with an `alg` (`encedo-oidc`),
`exdsaVerify` with an `alg` (`encedo-pgp`) and every `ecdh` caller.

As it stands nobody reads `hemCheckin()`'s value, nobody catches `AbortError`
by name, and everybody constructs `new HEM(url, {debug?})`, so the current
changes reach no consumer: `hemCheckin` returning an object is still truthy,
cancellation as `HemError` (`aborted`) is only ever caught by code, and the
`initialize` signature change touches a method no consumer calls.

`listKeys()` returns `{ list, total }` instead of a bare array (2026-09-04), and
its entries carry `created` / `updated` like `searchKeys()` does. The device has
always answered `{ list, total, listed }`; dropping `total` meant a UI could not
say how many keys there are, or page without guessing. Nothing outside this repo
calls `listKeys` (grep over every sibling consumer: they all use `searchKeys`),
so the break costs nobody a fix.

`createKeyPair()` and `deriveKey()` take `mode` as a last argument and send the
field only when the caller passes one (2026-09-04, corrected 2026-09-11). It
says what an asymmetric key may be used for, and only a key that can do two
jobs needs telling — the NIST curves, where the same key does ECDH and ExDSA.
The old `MODE[type] ?? type` sent `mode: 'AES256'` for an AES key, and the
first pass at this kept sending `ExDSA` / `ECDH` for the 25519 curves out of
habit. Neither is what the device asks for: hem-api-tester test_10 creates all
23 supported types and sends `mode` for SECP256R1, SECP384R1, SECP521R1 and
SECP256K1 only. So a consumer creating ED25519 or CURVE25519 keys now sends one
field fewer than it did. The device has always accepted both, but this has not
been tried against a module since the change — do that before relying on it.

## The master secret (BIP39)

256 bits from `crypto.getRandomValues` ARE the master X25519 private key, and
the same 32 bytes are what the 24 words encode: `generateMnemonic` ->
`initialize({ mnemonic }, userPassword, cfg)` -> `authorizeMaster(mnemonic,
scope)`. Recovery is `mnemonicToEntropy`, which validates the checksum and
names the offending word, so a wrong word never reaches the device. The English
wordlist is embedded (2048 words, SHA-256 of the newline-joined list
`2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda`); tests pin
the official Trezor vectors.

The v1 Manager derived the master key differently: the BIP39 *seed*
(PBKDF2-HMAC-SHA512, 2048 rounds, salt "mnemonic") and then the 32 bytes
starting one hex character in (`seedHex.substr(1, 64)`), so every key byte
straddles two seed bytes. It loses no entropy, but no standard tool reproduces
it and v1 never checked the checksum. `legacyMasterSeed` reproduces it byte for
byte (cross-checked against jsbip39 + sjcl + tweetnacl), reachable only as
`authorizeMaster(..., { legacy: true })`, for devices already in the field.
Never derive a new master key that way.

`rebootToUsbMode` (was `usbMode`) is not used by the Manager (USB ACM uploads
have their own webshell); the method stays for other callers.

## API spec source

The SDK is for firmware 1.3 and later (decided 2026-11-06: older firmware is
retired with 1.3, so there is no compatibility with it). Firmware 1.4 is
covered whole since tag `sdk_fw_1.4.0` (2026-12-25), from the claude.ai
artifact "HEM REST API 1.4.x - changes" and Jira DEV-440; a 1.4 option is
refused with `fw_unsupported` on 1.3 before the request. The firmware's own
reference is the first source: `encedo_firmware/docs/HEM_API_reference_1.3.x.md`
(sibling repo, also rendered as `docs/out/HEM_API_reference_1.3.x.html`) -
every endpoint, field, status code and the order the checks run in, generated
from the firmware source. Then:

- **<https://docs.encedo.com/hem-api>** — the published reference: every
  endpoint, its request body and its fields. Start here for what a field means
  and whether it is required.
- **`hem-api-tester`** (sibling repo, typically at `../../hem-api-tester`) —
  the reference implementation, run against real devices. Read the matching
  `test_*.php` and `libs/lib.php` for what a correct request actually looks
  like, and for the shapes the published reference leaves out.

Where the docs say a field is optional, the PHP shows when it is sent in
practice: `mode`, for instance, is documented as "Key operation mode (for NIST
ECC only)" and test_10 sends it for the four SECP* curves and for none of the
other 19 types.

The newest rendering of the reference is the claude.ai artifact "HEM REST
API 1.3.x" (updated 2026-11-13, DEV-511); the `.md` on the firmware branch
checked out may be older. The SDK was read against it end to end on
2026-11-15 (MIGRATION.md, first section).

`/api/diag/*` endpoints (memory dump, fault injection) are **intentionally not
implemented** — they are hardware-destructive Common Criteria test hooks.

## Conventions when adding a method

1. Public method = thin wrapper over `#req`. No business logic beyond shaping
   the request body and unwrapping the response field.
2. Binary in / binary out: data parameters and return values are `Uint8Array`;
   base64 encoding/decoding happens inside the method (`toB64` / `fromB64`).
   A string where bytes are expected is UTF-8 text; a peer public key is
   always bytes. Required arguments go positionally, the rest in one options
   object - an optional value never sits in front of the options (no
   `alg = 'Ed25519'`, `expSeconds = 300` positionally). A peer key is always
   `{ extKid }` or `{ pubkey }` in the options, even where it is required
   (`ecdh`: `applyPeerKey(..., { required: true })`), never told apart by its
   type. Read the options with `optsArg(op, arguments, n)`, which throws on a
   call written for an older positional form instead of letting it run with
   defaults. Device limits go in `LIMITS`, with the section of the API
   reference they come from. Match `exdsaSign` / `ecdh` as the style reference.
3. `*Verify` methods resolve to the device's `verified` (`true` / `false`):
   the device answers 200 for every well-formed request, a wrong signature
   included, and puts the verdict in the body. Any other status throws.
4. Document the **required scope** in the JSDoc.
5. Multi-step / polling flows (broker interaction): model them on
   `authorizeRemote` / `registerExtAuth` — support `pollInterval`,
   `pollTimeout`, `onPending`, `signal`. The loop itself is `Broker.#poll`;
   add a `waitX()` on `Broker` and compose it from `HEM`. A flow that leaves
   something pending on the broker when cancelled must withdraw it (see
   `authorizeRemote` deleting its event).
6. A new backend endpoint is a new `Broker` method, never a URL inside `HEM`.
7. Keep it dependency-free and DOM-free. Visualization (e.g. rendering a QR
   code) stays out of the SDK — hand data to the caller via a callback.
8. Cover it in `test/sdk.test.mjs`: extend the mock with the endpoint and add
   a `test()` that drives the public method.
9. One to one with the firmware API (owner's decision, 2026-11-15): every
   release endpoint has a method, also those no application uses in the field
   - factory (`installProvisioning`, `provision`, `Broker.provisioning`), the
   host system (`bootstrap`, the OpenWrt inject), service (`rebootToUsbMode`).
   Their JSDoc says where they are used, starting with "In practice:", so a
   reader knows before calling one. The method follows the API as it is; the
   comment, not missing code, says what is practical.

## After any change to `hem-sdk.js`

1. `node --check hem-sdk.js` — syntax gate; then `node --test test/sdk.test.mjs`.
2. Rebuild the browser bundle: `npx rollup -c rollup.browser.config.js`.
3. Update `hem-sdk.browser.d.ts` with the new/changed signatures.
4. Update `README.md` (group table) and `EXAMPLES.md` if the public API changed.
5. Commit `hem-sdk.js`, the rebuilt bundle, `.js.map`, `.d.ts` and the docs
   together — the bundle must never lag the source.

## A stripped build per project (`rollup.mini.config.js`)

A project that uses a dozen of the ~80 HEM methods can ship only those:
`KEEP=keep.json OUT=hem-sdk.mini.js npx --yes rollup@4.63.2 -c
rollup.mini.config.js`. The plugin parses `hem-sdk.js`, keeps the listed
methods and every method they reach through `this.x` / `this.#x` (to a fixed
point), removes the rest of class `HEM`, and rollup's tree-shaking drops what
nothing kept reaches (Attest, the mnemonic helpers, the log verifier...). The
exports are `HEM` and `HemError` unless the keep file names others. Same input,
same bytes (checked across rollup 4.63.1 / 4.63.2), no path of the building
machine in the output. A method that was not kept is `undefined` on the
instance, so a project that starts calling one fails at once.

Why not split `hem-sdk.js` into modules instead: the `#private` fields are
reachable only inside the class body, so a split needs an internal accessor
for every one of them, and buys nothing the stripped build does not.
`test/mini.test.mjs` covers it when `ROLLUP` points at a rollup binary.

## npm package (2026-11-15)

`package.json` makes the repo an npm package, `@encedo/hem-sdk`, still
`"private": true` - where and under what name it is published is not decided
yet (the owner holds the Encedo name; a teammate's `@kajtomato/encedo-hem-sdk`
exists on npm, the aim is one official package, made from this repo).
`"type": "module"` is load-bearing: without it Node before 22 reads
`hem-sdk.js` as CommonJS and the import fails. `exports`: Node gets
`hem-sdk.js`, bundlers with the `browser` condition `hem-sdk.browser.js`,
types `hem-sdk.browser.d.ts`. `engines` node >=22: Node 18 has no global
`crypto` (every test fails), Node 20 is out of support and lacks
`Array.fromAsync` the tests use. Checked: `npm pack`, install in a clean
Node 22 / 24 project, `import`, `require()` and `tsc --strict` (nodenext).

## Gotchas

- Browser X25519 needs Chrome 113+ / Firefox 130+.
- Attestation PoPs (2026-12-20): `Attest` checks every method the firmware
  has, like hem-api-tester test_13. X448, Ed448, ML-DSA, ML-KEM come from Web
  Crypto (Node 24.7+: 'raw-public' keys, `encapsulateBits`; no browser yet):
  missing, they are `unsupported` and the way out is `attest.challenge()`
  (attest.encedo.com checks the PoP). secp256k1 (no Web Crypto anywhere) and
  HPKE (sender, export only) are written out in the SDK; HPKE is pinned by the
  RFC 9180 / hpke-pq vectors in `test/hpke-vectors.json`. Node's Web Crypto
  HKDF caps `info` at 1024 B, and a KEM PoP's info holds the ML-KEM key, so the
  PoP MAC key is HKDF done on HMAC (`popMacKey`).
- `mode` on a create, derive or import says what a key may do, and only the
  types that can do more than one thing take one (`KEY_MODES` in the source,
  from the API's key-type table): the NIST curves ECDH / ExDSA / both and
  (P-256/384/521) HPKE, ED25519 ECDH on top of signing, X25519 / X448 and
  ML-KEM HPKE; `ECDH_RAW` (firmware DEV-520, in the SDK since 2026-11-26) on
  every type that agrees keys, with `,ExDSA` where the plain mode takes it.
  The SDK sends one only when a caller passes it, and
  `checkMode()` throws `bad_mode` for a mode that does not fit the type before
  the device answers a bare 400. Import takes no HPKE and no ECDH_RAW.
- `searchKeys` sends the pattern base64-encoded with the anchor on the base64
  text: `^` prefix, `$` suffix, none for anywhere. The paging of list and
  search runs on `listed`, not on the length of `list` (see `listKeys`).
- Storage lock/unlock has no disk argument: the disk is selected by the token
  scope (`storage:disk<N>:rw`). The Manager v1 called `/unlock/ro` and
  `/unlock/rw`; those sub-paths are legacy (hem-api-tester test_12 uses the
  bare path).
- The QR payload of `registerExtAuth` carries `hash = base64(SHA-256(request))`
  over the device's ext-auth challenge; the phone checks it. Key order in the
  JSON matters.
- `domainTaken` reads the broker's 200 as "taken" and 404 as "free" (the v1
  Manager treated any failure as free); confirm against the backend before
  relying on it in a UI.

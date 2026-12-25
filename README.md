# hem-sdk-js

Encedo HEM SDK — JavaScript.

A dependency-free client for the Encedo **HEM** hardware security device. Runs in
the browser (Web Crypto + `fetch`) and in Node.js. Key material never leaves the
device — the SDK only sends challenges and receives signatures, public keys or
shared secrets.

## Requirements

- **Browser**: Chrome 113+ / Firefox 130+ (X25519 in the Web Crypto API).
- **Node.js**: 22+ (global Web Crypto with X25519 / Ed25519; older lines are
  out of support). In Node every request goes through `node:https`, not `fetch`.
- Checking an attestation PoP locally (`Attest.prepare` / `verify`) of an
  X448, Ed448, ML-DSA or ML-KEM key needs those in Web Crypto: Node 24.7+ has
  all four, browsers none so far. Without them the SDK throws / reports
  `unsupported`; `attest.challenge()` has attest.encedo.com check them instead.

## Install

```bash
npm install @encedo/hem-sdk        # once published; until then: npm install github:encedo/hem-sdk-js
```

```js
import { HEM, HemError } from '@encedo/hem-sdk';   // Node: hem-sdk.js; bundlers for the browser: hem-sdk.browser.js
```

`require('@encedo/hem-sdk')` works too in Node 22 (it loads the ES module).
Types come with the package (`hem-sdk.browser.d.ts`). A page without a bundler
loads `hem-sdk.browser.js` as a module, as before.
- No runtime dependencies.

## Files

| File | Purpose |
|------|---------|
| `hem-sdk.js` | ES module source — import this in Node or with a bundler. |
| `hem-sdk.browser.js` | Pre-built browser bundle (ES module). |
| `hem-sdk.browser.js.map` | Source map for the browser bundle. |
| `hem-sdk.browser.d.ts` | TypeScript type declarations. |
| `package.json` | npm package: `type: module`, `exports` (Node / browser / types), `engines`. |
| `rollup.browser.config.js` | Rollup config for the browser bundle. |
| `test/sdk.test.mjs` | End-to-end test against a mock device and broker (`node --test test/sdk.test.mjs`). |
| `test/hpke-vectors.json` | RFC 9180 / draft-ietf-hpke-pq test vectors the HPKE sender is checked against. |

Rebuild the browser bundle after changing `hem-sdk.js`:

```bash
npx rollup -c rollup.browser.config.js
```

## Quick start

```js
import { HEM, HemError } from './hem-sdk.js';

const hem = new HEM('https://abc.ence.do');

const health = await hem.hemCheckin();                      // once, first; { status, newfws?, newuis? }
await hem.authorizePassword('my-password', 'keymgmt:list');  // remembered for this device boot
const { list, total } = await hem.listKeys();                 // the SDK picks the token (DEV-535)
```

A method called without a token picks one itself: any cached token holding a
scope the call accepts (`REQUIRED_SCOPES`), otherwise a new one for the first
of them - with the password remembered for this device boot, or the
`authorize(scope)` callback given to the constructor (where a UI asks for the
password or the phone). A token passed is used as it is; `null` means no token.
Tokens of a previous device boot are dropped: before a cached token is used
(at most every 10 s) the SDK reads the `spk` of a login challenge
(`GET /api/auth/token`, no token) - the device makes a new one at every
power-up. A token it picked that the device refuses with 401 is replaced once.

## Device and broker

Two classes, one boundary. **`HEM`** is the device: everything it does works
with the device alone, so a module behind an air gap authorises with a
password, manages keys, unlocks storage and reads its audit log without a
network. **`Broker`** is the Encedo backend at `api.encedo.com`: the clock
check-in, mobile push authorisation, pairing and listing mobile
authenticators, software downloads, `*.ence.do` domains with their TLS
certificates, provisioning, and sharing a key by e-mail. Every call to the
backend lives in `Broker`, one method per endpoint; `HEM` composes them with
device calls and exposes its instance as `hem.broker` for the calls a page
makes on its own (a domain check while the user types).

```js
const hem = new HEM('https://abc.ence.do', { broker: 'https://api.encedo.com' });
const { prefix } = await hem.broker.domainPredefs();
```

See **[EXAMPLES.md](./EXAMPLES.md)** for commented usage of every operation.

## What it does

The SDK wraps the HEM device REST API. Operations are grouped as:

| Group | Operations |
|-------|------------|
| **Checkin** | `hemCheckin` — connection test + clock sync (call once, first); returns `newfws` / `newuis` when an update is available |
| **Authentication** (a scope is a string or an array of 1..8; a cached token serves each scope it holds, until its exp or until the device refuses it) | `authorizePassword`, `authorizeRemote` (mobile push; cancelling withdraws the event; `require: { uv }` asks the app for a fingerprint / PIN), `authorizeMaster` (the 24 words), `initialize` (device initialisation); `ctx` a text or on firmware 1.4 an object that limits the token (`u` uses, `h` one message: `messageHash`) |
| **Master secret** | `generateMnemonic`, `entropyToMnemonic`, `mnemonicToEntropy`, `validateMnemonic`, `BIP39_WORDS` (the word list, for suggesting words as they are typed) — BIP39, where the entropy *is* the master key |
| **Mobile authenticators** | `registerExtAuth` (pair; hands the QR payload to the caller, `onReply` asks whether the code the phone shows matches `pairingCode`), `listExtAuth`, `deleteExtAuth`, `testExtAuth` (eight digits pushed to one phone, which shows them), `hasExtAuth`, `getExtAuthMac` |
| **Provisioning and domains** | `provision` / `installProvisioning` (device certificate), `registerDomain` (`<prefix>.ence.do` + TLS) |
| **Stripped build** | `rollup.mini.config.js`: only the methods a project lists, with what they call (CLAUDE.md) |
| **Key management** | `listKeys`, `searchKeys` (prefix / suffix / anywhere, type and mode filters), `listKeysAll` / `searchKeysAll` (every page, async generators), `getKeyPublicInfo`, `createKeyPair`, `deriveKey` (ECDH or HMAC parent), `importPublicKey`, `updateKey`, `deleteKey`, `whyRefused` — every key in one shape, `HemKey`. Firmware 1.4: `enabled`, a validity period (`nbf` / `exp`), a read-only description (`DESCR_RO`), signing only with a phone's approval (`policy`) |
| **Cryptography** | `exdsaSign`/`exdsaVerify` (EdDSA/ECDSA, `det`, `ctx`), `ecdh` (peer bytes or KID; raw, digest or HKDF), `ecdhHkdf` (several keys from one agreement), `hmacHash`/`hmacVerify` (KMAC on firmware 1.4), `mac`/`macVerify` (AES-CMAC / GMAC, firmware 1.4), `cipherEncrypt`/`cipherDecrypt` (AES-CBC/GCM, ChaCha20-Poly1305), `cipherWrap`/`cipherUnwrap` (AES-KWP on firmware 1.4), `mlkemEncaps`/`mlkemDecaps`, `mldsaSign`/`mldsaVerify` (post-quantum; HashML-DSA and external μ), `xwingEncaps`/`xwingDecaps`, `hpkeSeal`/`hpkeOpen` (RFC 9180), `kdf` (HKDF, SP 800-108), `otp`/`otpVerify` (TOTP, HOTP), `random`. The `*Verify` calls resolve to the device's verdict, `true` or `false` |
| **System** | `getVersion`, `firmware` (the version as numbers; a 1.4 option on 1.3 throws `fw_unsupported`), `getStatus`, `getConfig`, `setConfig`, `setUserPassword`, `getAttestation`, `reboot`, `shutdown`, `selftest`, `defragCheck`/`defragStart` (key storage reclaim), `bootstrap` (before personalisation: HTTPS, EPA attestation key) |
| **Upgrade** | `rebootToUsbMode`, `uploadFirmware`/`checkFirmware`/`waitFirmwareCheck`/`installCheckedFirmware` (firmware 1.4: through the broker's approval) / `installFirmware`, `uploadUi`/`checkUi`/`waitUiCheck`/`installUi` (uploads take `onProgress`; the checks answer null while the device is still verifying, the waits poll) |
| **Storage** | `lockStorage`, `unlockStorage` |
| **Audit log** | `getLoggerKey` (with a nonce of ours), `listLogFiles`, `getLogFile`, `verifyLogFile` |
| **Cache** | `clearCache`, `clearKeys` |
| **Broker** (`hem.broker`) | `checkin`, `session`, `eventNew`/`eventCheck`/`eventDelete`/`waitEvent`, `registerInit`/`registerCheck`/`registerFinalise`/`waitRegistration`, `subscribersList`/`subscribersDelete`/`subscribersTest`, `download`, `firmwareValidate`, `domainPredefs`/`domainTaken`/`domainRegister`/`domainStatus`/`waitDomain`, `provisioning`, `shareEmailPubkey` |
| **Attestation** (`Attest`, `hem.attest`) | `Attest.prepare` (challenge checked here), `hem.attest` (the device signs), `Attest.verify` (token + PoP - signature, ECDH-MAC, KEM-MAC, HPKE export, every key type the firmware has - and the login context - `auth`, `org`, `age` - no network), `attest.verifyDevice` (certificate issued by a device CA, chain to the pinned Encedo root), `attest.challenge` + `attest.validate(jwt, { challenge })` (attest.encedo.com makes the request and checks every PoP: a third party, and the way for a runtime without X448 / ML-KEM, i.e. a browser), `attest.validate` / `skidKnown` / `pki` (attest.encedo.com) |
| **Helpers** (exported functions) | `verifyLog` (audit log, format v2, pure Web Crypto), `verifyLoggerKey` (the device signed the nonce it sent with the key, under the label `encedo-logger-key:v1:` - firmware with DEV-519), `jwtParse`, `hpkeSendExport` (RFC 9180 sender, export only, on Web Crypto) |

### The master secret

A HEM's master identity is 256 bits of entropy from the CSPRNG. Those 32 bytes
**are** the master X25519 private key, and the same 32 bytes are what the 24
words encode — so the words on a Proof of Personalization are the key itself:
any BIP39 implementation decodes them, and the checksum catches a mistyped
word before anything reaches the device.

```js
const mnemonic = await generateMnemonic();          // show it, print it, never store it
await hem.initialize({ mnemonic }, userPassword, { user: 'Ann', hostname: 'my.ence.do' });
const token = await hem.authorizeMaster(mnemonic, 'system:config');
```

Full signatures are in [`hem-sdk.browser.d.ts`](./hem-sdk.browser.d.ts).

## Scopes

Every JWT is issued for a scope that authorizes a class of operations. The SDK
knows them per method (`REQUIRED_SCOPES`, DEV-535); a caller needs them only to
ask for a token up front:

| Scope | Authorizes |
|-------|------------|
| `keymgmt:list` | `listKeys` |
| `keymgmt:search` | `searchKeys` (or `keymgmt:list`, or `auth:ext:pair`; no token at all for a prefix of ≥ 6 bytes when the device has `allow_keysearch`) |
| `keymgmt:gen` | `createKeyPair`, `deriveKey` (also `getKeyPublicInfo`) |
| `keymgmt:derive` | `deriveKey` |
| `keymgmt:imp` | `importPublicKey` |
| `keymgmt:upd` | `updateKey` |
| `keymgmt:del` | `deleteKey` |
| `keymgmt:get` | `getKeyPublicInfo` |
| `keymgmt:use:<KID>` | all `/crypto/*` operations on that key, and `getKeyPublicInfo` of it (X-Wing and HPKE with two keys: both, in one token) |
| any valid token | `random`, `hpkeSeal` to `{ pubkey, kem }`, `getAttestation` |
| `system:config` | `getConfig`, `setConfig`, `setUserPassword`, `registerExtAuth`, `listExtAuth`, `deleteExtAuth`, `testExtAuth`, `registerDomain`, `selftest`, `defragCheck`, `defragStart`, `reboot`, `shutdown`, `rebootToUsbMode` and the upgrade checks / installs |
| `system:upgrade` | all upgrade operations, `reboot` |
| `system:shutdown` | `reboot`, `shutdown` |
| `storage:disk<N>:rw` | `lockStorage`, `unlockStorage` for that disk |
| `logger:get` | `getLoggerKey`, `listLogFiles`, `getLogFile`, `verifyLogFile`, `getConfig` |

## Error handling

Every failure throws a `HemError` with `code` (machine-readable), `status` (HTTP
status or `0`) and `data` (response body when available). A cancelled request
or wait is `aborted`, a deadline is `timeout`, a refusal on the phone is
`denied`. See [EXAMPLES.md](./EXAMPLES.md#error-handling).

## Tests

```bash
node --test test/sdk.test.mjs
```

`test/sdk.test.mjs` runs the SDK against an in-process mock of the device and
the broker; the mock verifies the eJWT the SDK signs. No hardware needed.

```bash
node test/device.mjs [https://my.ence.do] [user password]
```

`test/device.mjs` runs every group against a real, personalised HEM (PPA,
firmware 1.3): key types and modes, paging, all crypto calls checked against
Node's own crypto, attestation with each PoP checked here and the device
certificate chained to pki.encedo.com, the audit log. It makes its own keys
(`SDK-TEST-*`) and deletes them; no reboot, wipe, upgrade or disk unlock.

## Security notes

- Passwords are zeroed in memory immediately after key derivation.
- Derived X25519 private keys are non-extractable `CryptoKey` objects, and
  none is kept: a remembered password (`authorizePassword`'s `remember`) is the
  session key of one device boot, K_s = X25519(user_sk, spk), a
  non-extractable HMAC key. It ends when the device reboots, after the
  optional `keyCacheTtl` seconds (`new HEM(url, { keyCacheTtl })`) or at
  `clearKeys()`, and gives no way back to the password's key.
- A password or the 24 words to an `http://` URL, and `initialize` /
  `setUserPassword` there, are refused (`plain_http_login`) unless
  `new HEM(url, { allowPlainHttpLogin: true })` - a service mode.
- Call `clearKeys()` on logout to forget the remembered password and the tokens.

## License

See [LICENSE](./LICENSE).

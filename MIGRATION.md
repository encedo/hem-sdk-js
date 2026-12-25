# Upgrading the SDK

## Firmware 1.4, part 3: MAC, KMAC, KWP, attestation, log (2026-12-25) - tag `sdk_fw_1.4.0`

Nothing breaks: a call that worked before works the same way. With parts 1
and 2 below, the SDK covers the whole API of firmware 1.4.0 (`key_ops` and
`TYPED` come with 1.4.1 or later); every option of 1.4 throws
`fw_unsupported` on a 1.3 module before the request.

- `mac()` / `macVerify()` (new): AES-CMAC and AES-GMAC (crypto/mac, DEV-492),
  a stored AES key or an ECDH peer with hkdfCtx / hkdfSalt; GMAC returns its iv.
- `hmacHash` / `hmacVerify`: alg `KMAC128` / `KMAC256` with `customization`
  (and `len` for the hash), DEV-497. `hmacVerify` throws 403 for a key the
  module refuses to use, instead of answering false.
- `cipherWrap` / `cipherUnwrap`: alg `AES128-KWP` ... `AES256-KWP` (RFC 5649,
  DEV-487), any length 1..2048, no iv.
- `attest()` and `Attest.prepare()`: `scope` (DEV-542) - only the blocks
  named. `Attest.verify` takes a token limited that way (the device block only
  when `device` or `assurance` is named), returns `scope`, and `auth` carries
  `ctx`, `exp`, `left` (DEV-552).
- `createKeyPair` / `deriveKey`: `attest` - the attestation of the new key in
  the same call (DEV-536): the entry's `attestation`, or `attestationError`
  when the key was stored without one. `deriveKey`: `kem` (hybrid ECDH +
  ML-KEM-768, DEV-538); its token also holds `keymgmt:use:<kem.kid>`
  (`REQUIRED_SCOPES.deriveKey` is a function of the call's arguments now, like
  xwingDecaps).
- `parseSignLogEntry()` (new export): KID, digest and token ctx of a signature
  entry in the audit log (DEV-551).
- Unchanged and fine: `system/config` takes `allow_bridge`, `gen_csr` and a
  P-384 `tls.key` through `setConfig` as given; `getVersion` returns
  `development` in an R&D build.
- What to do: nothing. A caller that read `REQUIRED_SCOPES.deriveKey` as an
  array calls it with the arguments (nothing in the consumers table does).

## Firmware 1.4, part 2: keys (2026-12-25)

Nothing breaks: a call that worked before works the same way.

- Every key entry has `enabled` (true on 1.3), `nbf`, `exp` and `policy`
  (null when not set); `flags` may hold `DESCR_RO`, `APPROVAL`, `POL`.
- `createKeyPair` takes `nbf`, `exp` and `policy: { approvers: [kid, ...] }`
  (DEV-489; only a key that just signs; the list cannot change). `deriveKey` and
  `importPublicKey` take `nbf` / `exp`; a `policy` there throws `invalid_arg`
  instead of being dropped. `mode` is a list of names in any order and takes
  `DESCR_RO` (DEV-548 / 550); `APPROVAL`, `POL`, `TYPED` throw `bad_mode`. On
  firmware 1.3 all of these throw `fw_unsupported`.
- `updateKey(token, kid, { label, descr, enabled })` - the older
  `updateKey(token, kid, label, descr)` works as before.
- `whyRefused(token, kid)` (new): `disabled`, `not_yet_valid`, `expired`,
  `approval` or null, read from the key, for a 403.
- `initialize`: `csr_key: 'p-384'` and the policies `usbmode_disabled` /
  `fw_upgrade_disabled` throw `fw_unsupported` on 1.3, which would ignore them.
- What to do: nothing.

## Firmware 1.4, part 1: version, token ctx, token cache, firmware install (2026-12-25)

Nothing breaks on firmware 1.3: a call that worked before works the same way.
What changes for every consumer is the token cache, and on firmware 1.4 the
firmware install.

- **The token cache (owner, 2026-12-25).** A token leaves the cache at its
  `exp`, or when the device refuses it with 401 - that token alone. A new
  `spk` no longer drops the tokens (firmware 1.4 makes a new one every 12 h
  and a token of the previous one lives to its own `exp`, DEV-533); it drops
  only the remembered password, K_s = X25519(user_sk, spk), which is bound to
  one spk. The SDK no longer asks for a login challenge before handing out a
  cached token (DEV-535's check every 10 s is gone). After a reboot of a 1.3
  module the first request with each cached token gets 401: a token the SDK
  picked is replaced and the request repeated, as before; a token the caller
  passed throws `http_401`, as before, and is gone from the cache.
  `authorizePassword` with a password typed takes a cached token only of the
  current spk, so signing in after a reboot still gets a new token.
- **`firmware()`** (new): the firmware the module runs, read once from
  `getVersion()` (which refreshes it). An option of firmware 1.4 on a 1.3
  module throws `fw_unsupported` before any request - a 1.3 module would
  ignore it without a word.
- **`ctx`** of a login (`authorizePassword`, `authorizeMaster`,
  `authorizeRemote`): a text of 1..64 bytes as before, 1..255 on firmware 1.4;
  a text starting with `{` or `!` throws `invalid_arg` (the firmware reserves
  them, DEV-549). On firmware 1.4 also an object, `{ h, l, u }` and for the
  phone `t`, `uv` (DEV-540 / DEV-559); `messageHash(data)` (new export) makes
  `h`. A token with `u` or `h` is never cached. `usesForce` and, for the
  phone, `onUsesLimit` answer the 409 of 64 live limited tokens, which is
  thrown as `uses_limit`.
- **`authorizeRemote` on firmware 1.4** sends `require` and `ttl` as `ctx.uv`
  and `ctx.t` of an object (a text ctx becomes its label `l`), which the module
  enforces. An Authenticator that knows only the text ctx may not show such a
  request: release the new Authenticator first. Without `require`, `ttl` or an
  object the request is the text of 1.3.
- **Firmware install on 1.4 (DEV-530).** `checkFirmware` / `waitFirmwareCheck`
  resolve the broker's challenge instead of `true`; `installFirmware(token)`
  throws `fw_approval_required` there (a GET is 404).
  `installCheckedFirmware(token, check)` (new) does both firmware: `true`
  installs at once as before, a challenge goes to `Broker.firmwareValidate`
  (new: `fw_device`, `fw_not_allowed`, `fw_unknown`) and its answer to
  `installFirmware(token, { approval })` (POST). 60 s from the check; do not
  check again in between.
- **Pairing on 1.4:** a 409 of ext/init or ext/validate is `too_many_phones`
  (8 apps paired, DEV-560).
- What to do: a firmware install calls `installCheckedFirmware(token, await
  waitFirmwareCheck(token))` instead of `waitFirmwareCheck` + `installFirmware`
  (the Manager). Code that relied on a new spk dropping every token: nothing
  in the consumers table does.

## Attest: every PoP method, and the challenge mode of attest.encedo.com (2026-12-20)

Nothing breaks: a call that worked before works the same way.

- `Attest.prepare` takes `pop: 'kem'` (ML-KEM-512/768/1024) and `pop: 'hpke'`
  (keys with mode HPKE), both with `type` and `pubkey` (the key's public key as
  the HEM gives it, `getKeyPublicInfo().pubkey`). `'ecdh'` also takes
  `SECP256K1` and `CURVE448`. The key type is now `type`; `curve` is still taken
  as its older name.
- `Attest.verify` checks every PoP the firmware makes: signatures of secp256k1,
  Ed448 and ML-DSA too, KEM-MAC, HPKE export (`pop.method` `'export'`). Where an
  Ed448 / ML-DSA signature gave `pop_unsupported` it is now checked, in a
  runtime that has them in Web Crypto (Node 24.7+); a browser still reports
  `pop_unsupported`. X448 / ML-KEM missing from the runtime make `prepare()`
  throw `HemError` `unsupported`.
- For 'kem' / 'hpke' the token's `key.pubkey.primary` must be the `pubkey`
  given to `prepare()`, else `'key'` fails. A state written by hand without
  `pubkey` (`{ aud, nonce, kid, pop: null }`, as encedo-oidc and the
  key-orchestrator build it) is checked as before.
- A token whose key is not a valid point no longer makes `verify()` throw on a
  signature or ECDH PoP: the PoP fails (`'pop'`).
- The ephemeral ECDH private key in `state` is non-extractable now, as its
  comment always said.
- New: `attest.challenge({ aud, kid, pop, type, pubkey, bind })` (POST
  /v1/device/challenge) and `attest.validate(jwt, { crt, challenge })`, whose
  answer then carries `pop`, `skid`, `key`, `bind` (EXAMPLES.md, "Challenge
  mode"). The service side is being deployed separately; until it is live
  `challenge()` gets an HTTP error.
- New export: `hpkeSendExport` (RFC 9180 sender, export only).
- What to do: nothing. A test that expected `pop_unsupported` for ML-DSA in
  Node (as `test/device.mjs` did) now gets the PoP checked.

## Key mode ECDH_RAW (2026-11-26, firmware DEV-520)

Nothing breaks: the SDK refused a mode the firmware has had since DEV-520.

- `createKeyPair` and `deriveKey` take `mode: 'ECDH_RAW'` on every type that
  agrees keys (SECP*, `ED25519`, `CURVE25519`, `CURVE448`) and
  `'ECDH_RAW,ExDSA'` where `'ECDH,ExDSA'` is taken (SECP*, `ED25519`). It is
  `'ECDH'` plus leave for `ecdh()` without `alg` to return the raw secret of
  that key on a device without the `raw_ecdh_enabled` policy. Before, both
  threw `bad_mode` and the key could only be made with a request written by hand.
- `importPublicKey` refuses both with `bad_mode` (the device answers 400: the
  raw secret needs the private key).
- `searchKeys` / `searchKeysAll` `mode` is passed through as before; the device
  matches every flag named, so `'ECDH'` lists the ECDH_RAW keys too and
  `'ECDH_RAW'` only them. A key's `flags` carry `'ECDH_RAW'` after `'ECDH'`.
- What to do: nothing.

## The SDK picks the token (2026-11-25, DEV-535)

Nothing breaks: a token passed is used as before.

- A token-protected method may be called **without** the token
  (`hem.reboot()`, `hem.exdsaSign(undefined, kid, data)`): the SDK uses any
  cached token holding a scope the call accepts (`REQUIRED_SCOPES`, exported),
  otherwise obtains one for the first scope - with the password remembered for
  this device boot, or `new HEM(url, { authorize: (scope) => token })`, where a
  UI asks the person. Without either: `auth_password_required`. `null` still
  means no token (an unpersonalised upgrade, a token-less search).
- Tokens of a previous device boot are dropped: a new `spk` in a login
  challenge (`GET /api/auth/token`, which the SDK asks itself at most every
  10 s before handing out a cached token) is a new boot - also for
  `authorizePassword` with a password
  typed - which used to return the cached token of the old boot (seen on a PPA
  after a reboot, 2026-11-25: the next call got 401).
- A token the SDK picked that the device refuses with 401 is dropped and the
  request sent once more with a new one.
- `authorize` is also called when the device refuses the login challenge with
  403 - after a boot its clock is not set until a check-in, which is the
  application's to make (a broker call): check in there, then log in.
- What to do: nothing; to stop naming scopes, drop the token argument and give
  the constructor an `authorize` callback.

## Attest: the attest.encedo.com paths moved to /v1/device/* (2026-11-25)

attest.encedo.com serves two branches of the Encedo Root CA since 2026-11-25:
devices under `/v1/device/*` and firmware releases under `/v1/firmware/*`. The
old paths `/v1/validate`, `/v1/skid/<hex>` and `/v1/pki` are gone (404).

- `attest.validate()` -> `POST /v1/device/validate`, `attest.skidKnown()` ->
  `GET /v1/device/skid/<hex>`, `attest.pki()` -> `GET /v1/device/pki` (the device
  CAs only). Same requests and answers, no signature changes.
- What to do: update the SDK. An older SDK gets 404 from these three calls
  (`HemError`); `verifyDevice` without `cas` then fails as its CA list cannot be
  fetched (encedo-oidc reports `ca_unavailable`). A caller that called the
  service directly changes the three paths.

## verifyDevice: the device certificate must come from a device CA (2026-11-25)

The Encedo Root CA has a second branch since 2026-11-25: the Encedo Signer CA,
which certifies the keys of the firmware release (cloud_signer operators and the
firmware publisher). Its certificates chain to the same root. Until now
`attest.verifyDevice()` accepted any certificate holding the attested key that
chained to the pinned root, so a certificate from that branch, issued for a P-256
key that also signed an attestation token, came back `ok: true`.

- `verifyDevice` now also requires the CA that issued the device certificate to
  be a device CA: Encedo Custody CA (HEM PPA) or Encedo EPA Custody CA (HEM EPA),
  pinned by the SHA-256 of their DER in the new export `ENCEDO_DEVICE_CA_SHA256`.
  Any other issuer gives `{ ok: false, reason: 'not_device' }` - a new reason
  value.
- New option `deviceCaSha256` (array of hex SHA-256), next to `rootSha256`, for a
  test PKI.
- What to do: nothing for real devices (a HEM PPA certificate is issued by the
  Custody CA). A caller that branches on `reason` should know `not_device`. A
  test with its own PKI passes `deviceCaSha256` as it passes `rootSha256`.
  encedo-oidc (`src/services/attestation.js`) uses the defaults and reports
  `chain:not_device`.

## A remembered password lasts one device boot; no password login over plain http (2026-11-24, DEV-532)

Behaviour changes, no signature changes. The wire format is the same: the
same `auth` eJWT, `iss` = the password's public key, HS256.

- **A remembered password is gone after the HEM reboots.**
  `authorizePassword(password, scope)` with `remember` (the default) used to
  keep the X25519 key the password derives to - a credential with no end. It
  now keeps the session key of this device boot, K_s = X25519(user_sk, spk),
  as a non-extractable HMAC key, bound to the device's `eid` and `spk`. The
  device has a new `spk` after every reboot (an upgrade, the reboot button, a
  power cut), so `authorizePassword(null, scope)` then throws `HemError`
  `auth_password_required` - the same code as before when nothing was
  remembered - and the remembered entry is dropped. What to do: on
  `auth_password_required` ask for the password again (a caller that handled
  `remember: false` already does). Tokens already issued are not touched.
- **New option `keyCacheTtl`** (`new HEM(url, { keyCacheTtl: 900 })`):
  seconds a remembered password lasts from the moment it was typed; 0 / not
  given is no limit of the SDK's own (until the device reboots or
  `clearKeys()`). A value that is not a number >= 0 throws `invalid_arg`.
- **Password login to an `http://` URL is refused.** `authorizePassword` (with
  a password or a remembered one) and `authorizeMaster` against a base URL
  that starts with `http://` throw `HemError` `plain_http_login` before any
  request: the eJWT (the public key in it is enough to test password guesses
  offline) and the token the device answers with would travel in the clear;
  the 24 words get the same rule. A token already cached is still returned
  (that sends nothing). `authorizeRemote` and every call with a token are not
  affected. What to do: use `https://`, or, where plain http is meant (a mock
  device on localhost, a test bench), `new HEM(url, { allowPlainHttpLogin: true })`.
- **`initialize` and `setUserPassword` to an `http://` URL are refused too**
  (2026-11-24, same option): the first sends the user password's key and
  the master public key, the second a new password's key, so the same
  `plain_http_login` comes before any request unless `allowPlainHttpLogin`.
  Plain http is a service mode (repairing TLS on a personalised device);
  the option is for that and for a local mock, not for everyday use.
- `authorizeMaster` remembers nothing (as before); `setUserPassword` derives
  from the passwords typed for it and never from the remembered one.

Who this touches: the Manager - `app/session.js` builds `new HEM(hem, { broker })`
with the URL from `app/config.js`, which is `http://` for the dev server's mock
module (`?hem=http://localhost:8080/mock`) and for a page served by the module
over plain http; its `dev/session.test.mjs` signs in to an `http://` mock.
Every other consumer constructs `new HEM(url, { debug? })` against an
`https://` device and keeps its copy until it takes this one; with it, a
remembered password needs asking again after a device reboot.

## setUserPassword needs the current password (2026-11-19, firmware DEV-519)

`setUserPassword(token, newPassword, { currentPassword })`. With a token the
password issued (role `U`), firmware with DEV-519 wants proof of the current
password as well: the HMAC of the device nonce is keyed with the shared secret
of the new key followed by that of the current one (64 bytes). A token on its
own - a session left open - no longer changes the password. With a token of
the 24 words (role `M`) nothing changes: the proof is over the new key alone,
which is how a forgotten password is replaced. The SDK reads the role from
the token and throws `HemError` `current_password_required` before any request
when a `U` token comes without `currentPassword`; a wrong current password is
`http_400` from the device (before, a wrong proof left the password unchanged
and answered 200). Who this touches: the Manager (settings, password card -
changed in the same sitting); no other consumer calls it.

## AES key size in alg (2026-11-18, firmware DEV-519)

With a stored AES key, `cipherEncrypt` / `cipherDecrypt` / `cipherWrap` /
`cipherUnwrap` take only the key's own size in `alg` - an `AES256` key takes
`AES256-*` (wrap: `AES256`). Before, a smaller size was accepted and used the
first bytes of the key; firmware with DEV-519 answers it with 400. The SDK
does not check it (it does not know the key size); a caller that asked for a
smaller size gets `HemError` `http_400`. The peer modes (`extKid` / `pubkey`)
are not affected.

## updateKey field by field; authorizeRemote refuses a widened scope (2026-11-18, firmware DEV-519)

- **`updateKey(token, kid, label, descr)`** changes what is given and keeps the
  rest - the firmware with DEV-519 does the same (`keymgmt/update`: an absent
  field is kept, `descr: ""` removes the description, a request with neither
  field is 400). `label` null keeps the stored label; `descr` not given keeps
  the description, `null` / `''` / empty bytes remove it. Before, leaving
  `descr` out removed the description. Who this touches: a caller that relied
  on that - pass `null` to remove it. The Manager passes the form's value, so
  an emptied field still removes it. A paired phone's record takes a new
  label; its description cannot change (409).
- **`authorizeRemote()`** checks the token against the request: the phone may
  approve less (the token is returned and cached on what it holds), a token
  with a value that was not asked for rejects with `HemError` code
  `scope_widened`. The firmware takes the phone's answer as it is - a decision
  made for DEV-519 - so this check is the SDK's.

## Logger key proof under a label (2026-11-18, firmware DEV-519)

`GET /api/logger/key` signs the ASCII label `encedo-logger-key:v1:` followed by
the nonce; before DEV-519 the device signed the nonce alone. The label keeps
the proof apart from the log header certificate, which the same key signs over
32 raw bytes. The answer has the same fields (`key`, `nonce`, `nonce_signed`),
and `nonce` is still the bare nonce.

- **`verifyLoggerKey()` checks the labelled signature only.** Against firmware
  without DEV-519 it resolves `false`, and so does `keyProven` of
  `verifyLogFile()`. What to do: upgrade the firmware; there is no switch for
  the old form.
- Who this touches: the Manager (the audit-log screen reads `keyProven`); no
  other consumer calls `getLoggerKey` / `verifyLoggerKey` / `verifyLogFile`.
- A verifier of your own: verify `nonce_signed` over
  `utf8('encedo-logger-key:v1:') || nonce`, 21 + 32..64 bytes.

## Checked against the API reference 1.3.x (2026-11-15)

The SDK was read against the firmware API reference as of 2026-11-13 (DEV-511
included). Every release endpoint has a method; these are the fixes.

- **`checkFirmware()` / `checkUi()` resolve `true` when the check passed.**
  The device answers 200 with no body, which the SDK read as `null` - the
  value that means "still checking" - so `waitFirmwareCheck()` and
  `waitUiCheck()` polled until their timeout against a real device. The mock
  in the tests answered with a body and hid it. A failed check is still 406,
  thrown. Who this touches: a caller that read fields of the old result (none
  known; the Manager passes it on as is).
- **`provision()` tells a provisioned device by `crt`.** A DIAG build returns
  `csr` (and `key`) next to `crt`, so the old test (`csr` present) asked the
  broker for a second certificate. An EPA (no `key`; its certificate comes with
  the bootstrap) is left alone: `config/provisioning` is PPA only.
- **`bootstrap()` takes `att.crt` and resolves `{ csr, match }`** (DEV-505
  (8)). `match` is null without `crt`. In the field the host system sends the
  bootstrap (OpenWrt inject); the method keeps the SDK one to one with the API.
- **Device limits checked before the request** (`HemError` `invalid_arg`
  instead of the device's bare 400): token `ctx` 1..64 bytes of UTF-8
  (`authorizePassword`, `authorizeMaster`, `authorizeRemote` with `require`
  added - the device dropped a longer one silently while the SDK cached the
  token under it), `authorizeRemote` `note` 1..128 bytes of UTF-8 (the
  reference says "chars", the firmware counts `strlen`, so `'ż'` is 2), message 1..2048 B in `exdsaSign` / `exdsaVerify` / `mldsaSign` /
  `mldsaVerify` / `hpkeSeal`, ciphertext up to 2064 B in `cipherDecrypt` /
  `cipherUnwrap` / `hpkeOpen` (17..2064), signature `ctx` 1..255 B, `aad`
  1..256 B, a KID in the path of `getKeyPublicInfo` / `deleteKey` 32 hex.
- **`aad` given as a string is UTF-8**, as everywhere else in the SDK (it was
  encoded as zero bytes).
- Comments and types: scope `system:upgrade` **or** `system:config` for the
  upgrade checks and installs; `installProvisioning` fails with 406 / 409, not
  403; `setConfig` cannot set `hostname` / `ip`; `getAttestation` per build.

## Firmware 1.3

From 2026-11-06 the SDK follows the firmware 1.3 API
(`encedo_firmware/docs/HEM_API_reference_1.3.x.md`) and nothing older:
firmware before 1.3 is retired with it. What changed for a caller, and what
to do about each. The SDK is shared: fix the project, not the SDK.

### Results that were wrong

- **`exdsaVerify`, `hmacVerify`, `mldsaVerify` resolve to `true` or `false`.**
  The device answers 200 for a wrong signature too, with `{"verified":false}`;
  the SDK used to resolve `true` for every 200, so an invalid signature passed.
  Check the value: `if (!(await hem.exdsaVerify(...))) reject()`. A non-200 still throws.
- **`verifyLog` reads format v2** (every line signed with Ed25519, per-file key
  certified by the device log key). The result is
  `{ ok, lines, headers, rotations, lost, gaps, line?, reason? }`;
  `reason` is one of `format`, `cut_front`, `no_header`, `header`, `rotate`,
  `signature` (v1's `hmac`, `sequence`, `no_key` are gone). A deleted line is a
  `gaps` entry and makes `ok` false while every other line still verifies.
- **The HKDF context of the cipher calls was never sent.** The option is now
  `hkdfCtx` (and `hkdfSalt`), 1..128 bytes each; `ctx` is gone. Data
  encrypted or wrapped with a `ctx` before was made without one: decrypt it
  without `hkdfCtx`.
- **`ecdh` / `ecdhKid` without `alg`** return the raw secret at the curve's
  length (P-384 48, P-521 66, X448 56 bytes) instead of throwing.

### Key management

```js
// before                                                    // now
listKeys(token, offset, limit)                               listKeys(token, { offset, limit, returnPubkey })
searchKeys(token, descr, offset, limit)        -> array      searchKeys(token, pattern, { match, offset, limit, type, mode, returnPubkey }) -> page
getPubKey(token, kid)                                        getKeyPublicInfo(token, kid)
createKeyPair(token, label, type, descrB64, mode)            createKeyPair(token, label, type, { descr, mode, returnPubkey })
importPublicKey(token, label, type, pub, descrB64, mode)     importPublicKey(token, label, type, pub, { descr, mode })
deriveKey(token, label, type, descrB64, kid, peerB64, mode)  deriveKey(token, label, type, kid, { pubkey, extKid, hkdfSalt, descr, mode, returnPubkey })
updateKey(token, kid, label, descrB64)                       updateKey(token, kid, label, descr)
```

- **A description is bytes**, not base64: pass a `Uint8Array`, or a string,
  which is taken as UTF-8 text. `null` / absent means none.
- **Every key comes back in one shape** (`HemKey`): `type` is the key type
  alone ('ED25519') and the device's flags are in `flags` (['ATT', 'PKEY',
  'ExDSA']); `description`, `pubkey`, `der` are bytes or null. `createKeyPair`
  and `deriveKey` return it too (with `kid`).
- **`searchKeys` returns a page** like `listKeys`: `{ list, offset, total,
  listed, deleted, invalid }`. Take `.list` where an array was used. Page on
  from `offset + listed` (a page with public keys ends after 3 PQC keys), until
  a page comes back empty. `match: 'suffix'` and `'contains'` are new.
- **`listKeys` pages on `listed`**, not on `list.length`: a record that fails
  its check takes a slot without being listed. The device gives at most 15 a page.
- **`mode` is checked against the key type** (`bad_mode`): `ED25519` + `ECDH`
  and `HPKE` (P-256/384/521, X25519, X448, ML-KEM) are allowed now; a mode on a
  type that takes none (ED448, ML-DSA, AES, HMAC) throws instead of being sent.

### System, upgrade, audit log

| before | now |
|---|---|
| `usbMode(token)` | `rebootToUsbMode(token)` — it restarts the device |
| `uploadFirmware(token, bytes, filename, opts)` | `uploadFirmware(token, bytes, { format, onProgress, signal })` — sent as `firmware.bin` / `firmware.hex` (Intel HEX detected) |
| `uploadUi(token, bytes, filename, opts)` | `uploadUi(token, bytes, { onProgress, signal })` — sent as `webroot.tar` |
| `getLoggerKey(token)` | `getLoggerKey(token, { nonce })` — pass a fresh nonce and check it with `verifyLoggerKey(answer, nonce)` |
| `listLog(token, offset)` | `listLogFiles(token, { offset, limit })` — the open file is not listed, it is `current` |
| `getLogEntry(token, id)` | `getLogFile(token, id)` — the open file is HTTP 409 (was 406) |
| `verifyLogEntry(token, id)` | `verifyLogFile(token, id)` — proves the key with a nonce first; `keyProven` |
| `authorizeRemote(scope, { expSeconds })` | `authorizeRemote(scope, { ctx, note })` — `ext/request` takes no `exp`; the phone's answer sets the token lifetime |
| `getVersion()` → `{ hwv, blv, fwv, fws, conf }` | `{ hwv, fwv, fwk, fws, fwc?, blv?, blk?, bls?, blc?, uis? }`; `{ token }` adds `sd_csd` / `sd_cid` |

`registerDomain(..., { newCertificate: false })` takes the attestation from
`GET /api/system/config/attestation` (the auth challenge carries none, so it
always failed). In Node, requests have no default timeout any more (it was
15 s, shorter than an ML-DSA signature may take); pass `timeoutMs` where one
is wanted.

### Cryptography

```js
// before                                                // now
exdsaSign(token, kid, msgString, alg, ctxB64)            exdsaSign(token, kid, data, { alg, ctx, det })   // data: bytes or text
exdsaSignBytes(token, kid, bytes, alg, ctxB64)           exdsaSign(token, kid, bytes, { alg, ctx })
exdsaVerify(token, kid, data, sig, alg)                  exdsaVerify(token, kid, data, sig, { alg, ctx })
ecdh(token, kid, peerPubKeyBase64, { alg })              ecdh(token, kid, { pubkey: peerBytes, alg, hkdfSalt, hkdfCtx, hkdfLen })
ecdhKid(token, kid, extKid, { alg })                     ecdh(token, kid, { extKid, alg })
hmacHash(token, kid, data, alg, { pubkey })              hmacHash(token, kid, data, { alg, pubkey })
hmacVerify(token, kid, data, mac, alg, { pubkey })       hmacVerify(token, kid, data, mac, { alg, pubkey })
cipherWrap(token, kid, alg, data, opts)                  cipherWrap(token, kid, data, { alg, ... })      // alg optional, AES256
cipherUnwrap(token, kid, alg, wrapped, opts)             cipherUnwrap(token, kid, wrapped, { alg, ... })
mldsaSign(token, kid, data)                              mldsaSign(token, kid, data, { ctx, mode })
mldsaVerify(token, kid, data, sig)                       mldsaVerify(token, kid, data, sig, { ctx, mode })
```

- **A peer public key is bytes** everywhere (`pubkey` of the peer modes,
  `ecdh`): a base64 string throws `invalid_arg`. Decode it first.
- **A context is bytes or text**, encoded by the SDK (`exdsaSign` took the
  caller's base64 before).
- New: `ecdhHkdf` (several HKDF outputs from one ECDH), `det` (RFC 6979
  ECDSA), alg `ECDSA` (prehashed), ML-DSA `mode` ('HashML-DSA-SHA256/384/512',
  'ML-DSA-mu'), `CHACHA20-POLY1305`. `mlkemEncaps` also returns `alg`.
- `cipherEncrypt`'s `iv` is never null.
- New calls, no change for anyone: `xwingEncaps` / `xwingDecaps`, `hpkeSeal` /
  `hpkeOpen`, `kdf`, `otp` / `otpVerify`, `random`, `defragCheck` /
  `defragStart`, `bootstrap`; attestation: `hem.attest` and the `Attest`
  class (EXAMPLES.md, Attestation).

### Authentication and system

- **A scope may be an array** of 1..8 values (`authorizePassword`,
  `authorizeMaster`, `authorizeRemote`): one token for several keys or
  operations, and X-Wing / HPKE with two keys need one. A cached token serves
  every scope it holds; `tokens` lists `scope` as the string or the array.
- `ctx` (1..64 characters, copied into the token) on all three.
- `initialize` caches the `system:config` token the device answers with.
- `getAttestation(token, { nonce })` binds `genuine` to the request;
  `unlockStorage(token, { mode: 'ro' | 'rw' })`.

### One rule for every signature (2026-11-07)

Required arguments go positionally; everything optional, and every peer key,
goes in the one options object. The 1.3 pass had left a few optional values
in front of the options (`expSeconds`, `alg`) and a peer that was told apart
by its type (bytes = a public key, a 32-hex string = a KID). Now:

```js
// the first 1.3 form                                     // now
authorizePassword(pw, scope, 900, { remember })           authorizePassword(pw, scope, { expSeconds: 900, remember })
authorizeMaster(words, scope, 300, { legacy })            authorizeMaster(words, scope, { legacy })
exdsaSign(t, kid, data, 'ECDSA', { det })                 exdsaSign(t, kid, data, { alg: 'ECDSA', det })
exdsaVerify(t, kid, data, sig, 'ECDSA')                   exdsaVerify(t, kid, data, sig, { alg: 'ECDSA' })
hmacHash(t, kid, data, 'SHA2-256', { pubkey })            hmacHash(t, kid, data, { alg: 'SHA2-256', pubkey })
hmacVerify(t, kid, data, mac, 'SHA2-256', { pubkey })     hmacVerify(t, kid, data, mac, { alg: 'SHA2-256', pubkey })
ecdh(t, kid, peerBytes, { alg })                          ecdh(t, kid, { pubkey: peerBytes, alg })
ecdh(t, kid, peerKid, { alg })                            ecdh(t, kid, { extKid: peerKid, alg })
ecdhHkdf(t, kid, peer, 'HKDF-SHA2-256', items)            ecdhHkdf(t, kid, { pubkey | extKid, alg?, items })   // alg defaults to HKDF-SHA2-256
xwingEncaps(t, kemKid, xKid)                              xwingEncaps(t, kemKid, { extKid: xKid })
xwingDecaps(t, kemKid, xKid, ct)                          xwingDecaps(t, kemKid, ct, { extKid: xKid })
```

- **`ecdh` names its peer as `deriveKey`, `hmacHash` and the cipher calls do**
  (`extKid` / `pubkey`), but requires one: no peer, both, a base64 string as
  `pubkey` or an `extKid` that is not 32 hex throw `invalid_arg` before a
  request.
- **An old positional call throws, it does not run with defaults.** Every
  method above checks that the place of the options holds an object (or
  nothing) and that nothing follows it, and throws `invalid_arg` naming this
  file otherwise. Without that, `authorizePassword(pw, scope, 900)` would have
  quietly asked for 300 s and `exdsaSign(t, kid, m, 'SHA256WithECDSA')` would
  have signed Ed25519.
- `hkdfLen` is checked (an integer 16..128) and so is the number of
  `ecdhHkdf` items (1..8), against `LIMITS` in the source.
- New: `listKeysAll(token, { returnPubkey })` and
  `searchKeysAll(token, pattern, { match, type, mode, returnPubkey })` walk
  every page (async generators; `Array.fromAsync(...)` for an array). A caller
  that read only the first page of a search got at most 15 keys.

### Who this touches

Fixed with the change: `encedo-manager` (the first 1.3 form; the 2026-11-07
rule above still has to be applied there: `authorizePassword` /
`authorizeMaster` with `SIGNIN_EXP` in `app/session.js`, and `dev/*.mjs`). To fix in the second pass:
`encedo-oidc`, `encedo-chat`, `encedo-pgp`, `encedo-meet`, `www` — see the
table in [CLAUDE.md](CLAUDE.md#downstream-compatibility-checked-2026-09-03).

---

# Upgrading to the merged SDK

Everything the Manager needed was on `manager-v2` for a week; it is on `main`
now and there are no branches. The public surface went from 52 methods to 83,
**nothing was removed**, and five things changed in a way that can break a
caller. This is the list, and what to do about each.

The SDK is shared: fix the project, not the SDK.

## 1. `listKeys()` returns `{ list, total }`, not an array

The device has always answered `{ list, total, listed }`; the SDK threw two
thirds of it away, so a caller could not say how many keys there are or page
without guessing.

```js
const keys = await hem.listKeys(token);              // before: an array
const { list, total } = await hem.listKeys(token);   // now
```

Entries also carry `created` and `updated` now, as `searchKeys()` entries
always did.

**Who this touches:** `listKeys` had no caller outside the Manager when this
was checked on 2026-09-04 — every project reads the keychain with
`searchKeys()`, which is unchanged. Grep for `listKeys` to be sure; if it
comes back empty, this one costs nothing.

## 2. `createKeyPair()` and `deriveKey()` take `mode` last, and send it only where it belongs

`mode` says what a key may be used for, and only a key that could do two jobs
needs one. The old code sent `MODE[type] ?? type`, which meant a key of type
`AES256` was created with `mode: 'AES256'` and one of `MLKEM768` with
`mode: 'MLKEM768'` — neither is anything the device asked for — and there was
no way to say `ECDH,ExDSA` for a NIST curve at all.

```js
await hem.createKeyPair(token, label, type, descr);                    // unchanged for 25519 keys
await hem.createKeyPair(token, label, 'SECP384R1', descr, 'ECDH,ExDSA'); // now possible
await hem.deriveKey(token, label, type, descr, kid, peer, mode);        // mode is last, optional
```

`mode` is for asymmetric keys that can do two jobs, and that means the NIST
curves and nothing else: one SECP key does ECDH and ExDSA, so it is told which.
Every other type the device supports — the 25519 and 448 curves, the symmetric
types, ML-KEM and ML-DSA — has exactly one use and takes no `mode`. The SDK now
sends the field **only when the caller passes it**, which is what the reference
client does: hem-api-tester test_10 creates all 23 supported types and sends
`mode: 'ECDH,ExDSA'` for the four SECP* curves alone.

A mode on a single-use key is allowed, and checked: the device refuses
`mode: 'ECDH'` on an `ED25519` key with a 4xx, because that key signs and
cannot agree anything. The SDK now catches that contradiction before the
request and throws `HemError` with code `bad_mode`, naming both the type and
the mode — an opaque status is no way to learn which argument was wrong. A mode
that matches the one thing the key does is passed through, pointless but
harmless, and a mode on any other type is sent as given.

**Who this touches:** every project creates `ED25519` or `CURVE25519` keys, and
those requests now carry one field fewer — the `mode: 'ExDSA'` / `mode: 'ECDH'`
the SDK used to add, which was right but redundant. No call site changes; only
the bytes on the wire, and the reference client sends the shorter form. Still,
**this has not been tried against a module since the change** — create one key
of each type against a real device before a release depends on it. A project
creating SECP* keys passes `'ECDH,ExDSA'` (or one of the two) as the last
argument.

## 3. `checkFirmware()` and `checkUi()` answer `null` while the device is still checking

The device verifies an uploaded image in the background and answers 201 or 202
while it is at it. The SDK threw the status away, so a caller could not tell
"still checking" from "checked, and here is the result".

```js
const result = await hem.checkFirmware(token);   // now: null while it is still checking
const result = await hem.waitFirmwareCheck(token, { onPending });  // or let the SDK poll
```

`waitUiCheck()` is the same for a UI bundle. Both take `pollInterval`,
`pollTimeout`, `onPending` and `signal`.

**Who this touches:** only something that uploads firmware or a UI bundle. If
a caller treated any resolved value as success, it now has to wait for a
non-null one — or call the `wait…` form, which is what the Manager does.

## 4. `authorizeRemote()` sends the `exp` the device requires

`POST /api/auth/ext/request` takes three fields and the published reference
marks all three required: `epk`, `scope` and `exp`, "Requested lifetime of the
token". The SDK sent the first two. A device reading a missing `exp` as zero
is looking at a request that expired in 1970, which is the shape of the
timestamp complaints seen when a phone authorisation is retried.

```js
await hem.authorizeRemote('keymgmt:list');                      // now asks for 300 s
await hem.authorizeRemote('keymgmt:list', { expSeconds: 120 }); // or say
```

`exp` goes out as an absolute epoch second, `now + expSeconds`, which is what
hem-api-tester test_6 sends (`'exp' => time()+120`) and therefore what runs
against hardware.

**Who this touches:** `oidc` and `meet` call `authorizeRemote`. No call site
changes — they get a field they should always have been sending. **Worth
re-testing a phone sign-in on each**, since this is the one change that alters
a request the device was already unhappy about.

## 5. `authorizeMaster()` always derives, and `clearKeys()` was already dropping the token cache

`authorizeMaster()` is new, so nothing can break on it, but the bug it had is
worth knowing about if you copied the pattern: it returned a cached token for
the scope, so the 24 words were never actually checked. It derives every time
now. `clearKeys()` drops the derived keys and every cached token, which is
what ends a session properly.

**Who this touches:** nobody yet. Listed so it is not rediscovered.

## What is new and costs nothing

Additive, so a project takes it when it wants it:

- **`Broker`** — every call to api.encedo.com as a class of its own, reachable
  as `hem.broker` or shareable between HEM instances. Check-in, the push
  events behind phone authorisation, pairing, subscribers, downloads,
  `*.ence.do` domains with `domainStatus`/`waitDomain`, provisioning, sharing a
  public key by e-mail.
- **BIP39** — `generateMnemonic`, `mnemonicToEntropy`, `entropyToMnemonic`,
  `validateMnemonic`, and `initialize({ mnemonic }, …)`. The 256-bit entropy
  **is** the master key and the words encode it; `{ legacy: true }` reproduces
  the v1 Manager's `seedHex.substr(1, 64)` for modules already in the field.
  `initialize()` still takes a password string as its first argument, so the
  old call keeps working.
- **`setUserPassword()`** — changes the everyday password without the password
  ever leaving the browser: it derives the new key and proves it with an HMAC
  of the device nonce under the shared secret.
- **`verifyLog()` and `verifyLoggerKey()`** — an audit-log file checked against
  the device's logger key, and the key checked against a nonce the device signs
  on the spot.
- **`hem.tokens`** — the scopes this client still holds, as `{ scope, exp }`,
  without handing out the JWTs.
- **External authenticators** — `listExtAuth`, `deleteExtAuth`, `hasExtAuth`,
  and `registerExtAuth` with the pairing QR payload fixed.
- **Uploads take `onProgress`**, and every request takes a `signal`.
- **Login context (FW 1.3, DEV-511)** — `Attest.verify` reads the device-signed
  `auth` block into `r.auth` (`method`, `age`, `authTime`, `org`, `actx`,
  `akid`, `trustedTime`) and checks it on request: `requireAuth`, `org`,
  `maxAge` (failed `auth` / `org` / `age`). A block that is malformed fails
  `auth` even unasked - a verifier that took every attestation so far keeps
  doing so, since the device builds the block correctly.
  `authorizeRemote({ require: { uv: 'bio' | 'pin' } })` adds `uv=…` to the
  `ctx` sent to the app (joined to a caller's with ';', 64 chars in all).
- **`authorizePassword(..., { remember: false })`** uses the derived key for
  that one call instead of keeping it, so the next scope needs the password
  typed again. Tokens are cached either way. It is what a "save password for
  this session" tick, left unticked, should do.

## Checking a project against it

```bash
cd <project>
git -C <path-to-sdk-copy> pull        # or update the submodule, or re-copy the bundle
grep -rn "listKeys\|createKeyPair\|deriveKey\|checkFirmware\|checkUi\|authorizeRemote" src/
```

Those five names, plus `authorizeRemote` for a project that offers phone
sign-in, are the whole blast radius. Everything else a project calls behaves as
it did.

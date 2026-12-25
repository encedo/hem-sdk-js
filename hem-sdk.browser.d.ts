export declare class HemError extends Error {
  code: string;
  status: number;
  data: unknown;
}

/** Decode a JWT payload without verifying it. Returns null on malformed input. */
export declare function jwtParse(jwt: string): Record<string, any> | null;
/** FW 1.4: `ctx.h` of a token for one message - base64 SHA-256 of the bytes that go into `msg` (a string is UTF-8). */
export declare function messageHash(data: Uint8Array | string): Promise<string>;

/**
 * The `ctx` of a token: a text (1..64 bytes of UTF-8, 1..255 on firmware 1.4, not starting with '{' or '!'),
 * or on firmware 1.4 an object that limits the token (DEV-540 / DEV-559). A token with `u` or `h` is not cached.
 */
export type TokenCtx = string | {
  /** base64 SHA-256 of the one message the token may sign: messageHash(). */
  h?: string;
  /** A label: what the token is for. */
  l?: string;
  /** 1..65535 requests the token is good for. */
  u?: number;
  /** Phone login only: the longest lifetime, 60..43200 s. */
  t?: number;
  /** Phone login only: the confirmation the app asks for. */
  uv?: 'bio' | 'pin';
};

/** The firmware the module runs, as HEM.firmware() reads it. */
export interface FirmwareVersion { text: string; major: number; minor: number; patch: number; development: boolean }

/** FW 1.4: what check_fw answers once the image passed - the challenge the broker approves. */
export interface FirmwareChallenge { fws: string; newfws: string; epk: string; nonce: string; mac: string; genuine?: string; sig?: string; [key: string]: unknown }
/** Six digits from SHA-256("encedo-pair-code" + reply): the code both screens of a pairing show. */
export declare function pairingCode(reply: string): Promise<string>;

/** verifyLog()'s answer for an audit-log file in format v2 (firmware 1.3+). */
export interface LogVerification {
  /** Every line verifies and `seq` has no gap. */
  ok: boolean;
  /** Lines verified (all of them when ok). */
  lines: number;
  /** Header lines: the first one and one per key rotation. */
  headers: number;
  rotations: number;
  /** Events the device dropped, from LOGGER_EVENTS_LOST lines. */
  lost: number;
  /** Deleted lines: `seq` jumps from `after` to `next`. Everything else still verifies. */
  gaps: Array<{ after: number; next: number }>;
  /** 1-based line of the file that failed, with `reason`. */
  line?: number;
  reason?: 'format' | 'cut_front' | 'no_header' | 'header' | 'rotate' | 'signature';
}

/** Verify an audit-log file (format v2) against the device log key (`key` from getLoggerKey(), base64 or bytes). */
export declare function verifyLog(deviceKey: string | Uint8Array, logText: string): Promise<LogVerification>;
/** FW 1.4 (DEV-551): the data of a signature entry (exdsa/sign, pqc/mldsa/sign) - KID, digest of the message, the token's ctx. */
export declare function parseSignLogEntry(data: Uint8Array | string): { kid: string; version: number | null; digest: Uint8Array | null; ctx: TokenCtx | null } | null;

/**
 * Verify that the device signed getLoggerKey()'s nonce (the label `encedo-logger-key:v1:` + the nonce,
 * firmware DEV-519; a signature over the nonce alone is false), so the key is one it holds.
 * Pass the nonce given to getLoggerKey() as `expectedNonce`, or the answer may be a replay.
 */
export declare function verifyLoggerKey(loggerKey: { key: string; nonce: string; nonce_signed: string } | undefined, expectedNonce?: Uint8Array | null): Promise<boolean>;

/**
 * BIP39 master secret. The entropy behind the words IS the master X25519
 * private key, so the 24 words on a Proof of Personalization are the key.
 */
export declare function generateMnemonic(strengthBits?: number): Promise<string>;
export declare function entropyToMnemonic(entropy: Uint8Array): Promise<string>;
/** Throws HemError `mnemonic_invalid` (naming the word) or `mnemonic_checksum`. */
export declare function mnemonicToEntropy(mnemonic: string): Promise<Uint8Array>;
export declare function validateMnemonic(mnemonic: string): Promise<boolean>;
/** The BIP39 English word list, in order (2048 words), for suggesting words as they are typed. */
export declare const BIP39_WORDS: readonly string[];

export interface PollOpts {
  pollInterval?: number;
  pollTimeout?: number;
  onPending?: () => void;
  signal?: AbortSignal;
}

/** MAC data from HEM.getExtAuthMac(); what the broker's paired-authenticator calls take. */
export interface ExtAuthMac {
  nonce: string;
  mac: string;
  eid: string;
  epk: string;
}

/**
 * The Encedo backend (api.encedo.com). Every call to it lives here; a device
 * behind an air gap never needs one. HEM composes these with device calls and
 * exposes its instance as `hem.broker`.
 */
export declare class Broker {
  constructor(url?: string, opts?: { debug?: boolean });
  readonly url: string;

  checkin(check: Record<string, unknown>): Promise<{ checked: string; [key: string]: unknown }>;
  /** With eid: the device's session, { epk, paired }. Without: an ephemeral session for one remote authorisation. */
  session(eid?: string | null): Promise<{ epk: string; paired?: boolean; [key: string]: unknown }>;

  eventNew(challenge: Record<string, unknown>): Promise<{ eventid: string }>;
  /** null while pending (HTTP 202). */
  eventCheck(eventid: string, opts?: { signal?: AbortSignal }): Promise<Record<string, unknown> | null>;
  eventDelete(eventid: string): Promise<unknown>;
  waitEvent(eventid: string, opts?: PollOpts): Promise<{ authreply?: string; deny?: boolean; [key: string]: unknown }>;

  registerInit(args: { epk: string; eid: string; request: string }): Promise<{ rid: string; link: string }>;
  registerCheck(rid: string, opts?: { signal?: AbortSignal }): Promise<{ pid: string; reply: string } | null>;
  registerFinalise(rid: string, confirmation: Record<string, unknown>): Promise<unknown>;
  waitRegistration(rid: string, opts?: PollOpts): Promise<{ pid: string; reply: string }>;

  subscribersList(mac: ExtAuthMac): Promise<Array<{ pid: string; [key: string]: unknown }>>;
  subscribersDelete(mac: ExtAuthMac & { pid: string }): Promise<unknown>;
  subscribersTest(mac: ExtAuthMac & { pid: string; code: string }): Promise<{ sent: boolean }>;

  /** Image announced by hemCheckin() as `newfws` / `newuis`, as bytes. */
  download(kind: 'firmware' | 'dashboard', version: string, opts?: { signal?: AbortSignal; timeoutMs?: number }): Promise<Uint8Array>;

  /** FW 1.4: the broker's approval of a firmware install. Throws `fw_device` (400), `fw_not_allowed` (403), `fw_unknown` (404). */
  firmwareValidate(challenge: FirmwareChallenge): Promise<{ iss: string; response: string }>;

  domainPredefs(): Promise<{ prefix: string[] }>;
  /** true when `<prefix>.ence.do` is already registered (200); false on 404; other failures throw. */
  domainTaken(prefix: string): Promise<boolean>;
  domainRegister(prefix: string, args: { genuine: string; csr?: string | null; ip?: string | null; cname?: string | null }): Promise<{ emp: string; key: string; crt: string; [key: string]: unknown } | { id: string; status?: string }>;
  /** Status of a registration that answered 201 with an id; the tls block once `status` is 'done'. */
  domainStatus(id: string): Promise<{ status: 'pending' | 'email_confirmed' | 'done' | 'failed'; [key: string]: unknown }>;
  /** Poll domainStatus until done. Rejects with `domain_failed` or `timeout`. */
  waitDomain(id: string, opts?: PollOpts & { onPending?: (status: string) => void }): Promise<{ emp: string; key: string; crt: string; [key: string]: unknown }>;

  provisioning(args: { csr: string; key: string; genuine: string }): Promise<Record<string, unknown>>;
  shareEmailPubkey(email: string, shareCode: Record<string, unknown>, auth?: string): Promise<unknown>;
}

export interface HemKey {
  kid: string;
  label: string;
  /** The key type alone: 'SECP256R1', 'AES256', 'GENERIC_DER', ... */
  type: string;
  /** Device flags: 'ATT' (made inside the HEM), 'PKEY' (private half stored), 'ECDH', 'ECDH_RAW', 'ExDSA', 'CERT', 'PQC', 'HPKE';
   *  FW 1.4 'DESCR_RO' (read-only description), 'APPROVAL' and 'POL' (a key with approvers). */
  flags: string[];
  /** The description field (up to 128 bytes, 255 on FW 1.4), or null when it is empty. */
  description: Uint8Array | null;
  /** Unix seconds, when the device reports them. */
  created: number | null;
  updated: number | null;
  /** When the call asked for it (`returnPubkey`), and getKeyPublicInfo(). */
  pubkey: Uint8Array | null;
  /** Certificate records, getKeyPublicInfo() only. */
  der: Uint8Array | null;
  /** FW 1.4: false for a disabled key; true on 1.3. */
  enabled: boolean;
  /** FW 1.4: the attestation JWT of a key made with `attest`; null otherwise. */
  attestation: string | null;
  /** FW 1.4: the key is stored, but its attestation could not be made (why). */
  attestationError: string | null;
  /** FW 1.4: usable from (unix seconds), when set. */
  nbf: number | null;
  /** FW 1.4: usable until; after it only decryption and verification. */
  exp: number | null;
  /** FW 1.4: signs only with the approval of one of these paired apps. */
  policy: { approvers: string[] } | null;
}

/** FW 1.4: fields a key gets when it is made and keeps for good (DEV-489). */
export interface HemKeyLimits {
  /** Usable from, unix seconds (1..2147483647). */
  nbf?: number | null;
  /** Usable until, after nbf. */
  exp?: number | null;
}

/**
 * One page of listKeys() / searchKeys(). Read on from `offset + listed`: a page
 * holds at most 15 slots, fewer with public keys (3 PQC keys end a page), and
 * an unreadable record (`invalid`) takes a slot without being in `list`.
 * listKeys(): until that reaches `total`. searchKeys(): until a page is empty
 * (`total` counts every record, not the matches).
 */
export interface HemKeyPage {
  list: HemKey[];
  offset: number;
  total: number;
  listed: number;
  deleted: number;
  invalid: number;
}

/**
 * 'ECDH', 'ExDSA', 'ECDH,ExDSA', 'HPKE', or 'ECDH_RAW' / 'ECDH_RAW,ExDSA' (as 'ECDH', and ecdh() may
 * return this key's raw secret without the `raw_ecdh_enabled` policy); checked against the key type
 * before the request (`bad_mode`). Import takes neither 'HPKE' nor 'ECDH_RAW'.
 */
/** What a key may do; FW 1.4: names in any order and 'DESCR_RO' added to any of them (or alone). */
export type HemKeyMode = 'ECDH' | 'ExDSA' | 'ECDH,ExDSA' | 'HPKE' | 'ECDH_RAW' | 'ECDH_RAW,ExDSA' | 'DESCR_RO' | (string & {});

/**
 * Peer-key selector shared by the /api/crypto/* endpoints. Setting either one
 * makes the device derive the operation's key by ECDH between `kid` and the
 * peer key instead of using `kid` directly; naming `kid`'s own public key
 * yields a key that never exists outside the device. Pass one, never both.
 */
export interface HemPeerKeyOpts {
  extKid?: string | null;
  /** Raw peer public key bytes (SECP* compressed 33/49/67 B, X25519 32, X448 56). */
  pubkey?: Uint8Array | null;
}

/** A peer that must be given (ecdh, ecdhHkdf): exactly one of the two. */
export type HemPeer =
  | { extKid: string; pubkey?: null }
  | { pubkey: Uint8Array; extKid?: null };

/** One HKDF output of ecdhHkdf(); hkdfLen 16..128, default the hash size. */
export interface HemHkdfItem {
  hkdfSalt?: Uint8Array | string | null;
  hkdfCtx?: Uint8Array | string | null;
  hkdfLen?: number | null;
}

/** A token scope: one value, or 1..8 distinct values (at most one storage:*). */
export type HemScope = string | string[];

export interface HemHkdfOpts extends HemPeerKeyOpts {
  /** HKDF context (info), 1..128 bytes, not starting with 'encedo-'; peer-key modes only. */
  hkdfCtx?: Uint8Array | string | null;
  /** HKDF salt, 1..128 bytes; peer-key modes only. */
  hkdfSalt?: Uint8Array | string | null;
}

export interface HemWrapOpts extends HemHkdfOpts {
  /** KEK size, default AES256 (RFC 3394). FW 1.4: the -KWP ones (RFC 5649, any length 1..2048, no iv). */
  alg?: 'AES128' | 'AES192' | 'AES256' | 'AES128-KWP' | 'AES192-KWP' | 'AES256-KWP';
  /** 8 bytes; default the RFC 3394 IV. */
  iv?: Uint8Array | null;
}

export interface HemCipherOpts extends HemHkdfOpts {
  /** CBC 16 B, GCM 12 B, ChaCha20 12 B - decrypt only. */
  iv?: Uint8Array | null;
  /** Additional authenticated data, 1..256 bytes (a string as UTF-8); GCM and ChaCha20-Poly1305. */
  aad?: Uint8Array | string | null;
  /** Authentication tag (GCM, ChaCha20-Poly1305) — decrypt only. */
  tag?: Uint8Array | null;
}

export type HemHpkeKem = 'DHKEM-P256' | 'DHKEM-P384' | 'DHKEM-P521' | 'DHKEM-X25519' | 'DHKEM-X448' | 'MLKEM512' | 'MLKEM768' | 'MLKEM1024' | 'X-Wing';

export interface HemHpkeOpts {
  /** Default: the KEM's suite. */
  kdf?: 'HKDF-SHA256' | 'HKDF-SHA384' | 'HKDF-SHA512' | null;
  aead?: 'AES128-GCM' | 'AES256-GCM' | 'CHACHA20-POLY1305' | null;
  /** 1..128 bytes. */
  info?: Uint8Array | string | null;
  /** 1..256 bytes (a string as UTF-8). */
  aad?: Uint8Array | string | null;
}

export interface HemOtpOpts {
  mode?: 'TOTP' | 'HOTP';
  digits?: 6 | 8 | null;
  /** TOTP, 15..300 s. */
  period?: number | null;
  /** TOTP, unix seconds; default the device clock. */
  time?: number | null;
  /** HOTP, required. */
  counter?: number | null;
}

export interface HemCipherResult {
  ciphertext: Uint8Array;
  /** Generated by the device; required to decrypt. */
  iv: Uint8Array;
  /** GCM and ChaCha20-Poly1305. */
  tag: Uint8Array | null;
}

/** DEV-535: the scopes each token-protected method accepts; the first is the one asked for when none is cached. An inner array: one token holding all of them. */
export declare const REQUIRED_SCOPES: Readonly<Record<string, Array<string | string[]> | ((...args: any[]) => Array<string | string[]>)>>;

export declare class HEM {
  constructor(hsmUrl: string, opts?: {
    broker?: string | Broker;
    debug?: boolean;
    /**
     * Seconds a remembered password lasts from the moment it was typed. 0 / absent:
     * no limit of the SDK's own (until the device reboots or clearKeys()).
     * Not a number >= 0: throws `invalid_arg`.
     */
    keyCacheTtl?: number;
    /**
     * Allow authorizePassword / authorizeMaster, initialize and setUserPassword against an `http://`
     * base URL - a service mode (TLS repair, a local mock). Default false: they throw `plain_http_login`
     * before any request (a cached token is still returned).
     */
    allowPlainHttpLogin?: boolean;
    /** DEV-535: a token for `scope` when a method is called without one and none is cached or remembered: ask for the password or the phone. */
    authorize?: (scope: string | string[]) => Promise<string>;
  });

  /** The Broker this instance uses for every api.encedo.com call. */
  readonly broker: Broker;

  /**
   * 3-step check-in (device, broker, device). Resolves with the device's
   * answer; `newfws` / `newuis` announce a newer firmware / UI image.
   * Throws `broker_error` or `network` when the broker is unreachable.
   */
  hemCheckin(): Promise<{ status: string; newfws?: string; newuis?: string; [key: string]: unknown }>;

  /**
   * Pass null or '' to use the remembered password (kept by an earlier call with
   * `remember`, the default). What is kept is the session key of this device boot,
   * K_s = X25519(user_sk, spk) as a non-extractable HMAC key: after the device
   * reboots, after `keyCacheTtl` or clearKeys() a call without the password throws
   * `auth_password_required`.
   * `remember: false` uses the password for this call alone; the next scope needs it again.
   * A cached token answers for every scope it holds; `ctx` is copied into the token. A typed password takes a cached
   * token only of the current session key (spk). A token leaves the cache at its exp or when the device refuses it.
   * Against an `http://` base URL without `allowPlainHttpLogin`: `plain_http_login`, nothing sent.
   * Firmware 1.4: a ctx object or over 64 bytes, and `usesForce` (on 1.3 they throw `fw_unsupported`); 409 with ctx.u
   * is `uses_limit`.
   */
  authorizePassword(password: string | null, scope: HemScope, opts?: { expSeconds?: number; remember?: boolean; ctx?: TokenCtx | null; usesForce?: boolean } | null): Promise<string>;

  /**
   * Mobile push authorisation. Cancelling (`signal`) or timing out withdraws
   * the event from the broker; rejects with code `aborted`, `timeout` or `denied`.
   */
  authorizeRemote(scope: HemScope, opts?: PollOpts & {
    /** Copied into the token. A text (with `require` / `ttl` added on firmware 1.3), or an object on 1.4 - where
     *  `require` and `ttl` become its `uv` and `t` and a text its label `l`. The token lifetime is the phone's answer. */
    ctx?: TokenCtx | null;
    /** What the app must ask of its user, sent as `uv=bio` / `uv=pin` in ctx. A request; the token's actx says what it did. */
    require?: { uv?: 'bio' | 'pin' } | null;
    /** 1..128 bytes of UTF-8 shown with the request on the phone. */
    note?: string | null;
    /** Seconds the token should live, 60..43200, sent as `ttl=<s>` in ctx: where the app's period choice starts (15 min without it). */
    ttl?: number | null;
    /** Firmware 1.4: send uses_force with the authreply (64 tokens with ctx.u live: the oldest ends). */
    usesForce?: boolean;
    /** Firmware 1.4: a 409 to a token with ctx.u - resolve true to send the same approval again with uses_force; else `uses_limit`. */
    onUsesLimit?: () => boolean | Promise<boolean>;
    /** Called when the phone approved less than was asked (values left out, a drive read-only); the token is still returned. */
    onNarrowed?: (narrowed: { asked: string[]; granted: string[]; missing: string[]; token: string }) => void;
    /** Less than was asked throws `scope_narrowed` (data: what onNarrowed gets) instead of returning the token. */
    requireAll?: boolean;
    /** Called once with the broker event id. */
    onEvent?: (eventid: string) => void;
  }): Promise<string>;

  /** An attestation JWT for the device (and a key with its PoP); Attest.prepare() makes `request`. Any valid token; with kid keymgmt:use:<kid>. */
  attest(token: string | null, request: AttestRequest): Promise<string>;
  /** Device certificate and attestation token; with `nonce` (32..64 B) the token is bound to this request. Any valid token.
   *  PPA: `crt` when provisioned, else `csr` + `key`; EPA: `crt` when the bootstrap `att.crt` matched, else `csr`.
   *  DIAG builds also return `csr` (PPA: and `key`) next to `crt`. */
  getAttestation(token: string | null, opts?: { nonce?: Uint8Array | null }): Promise<{ genuine: string; crt?: string; csr?: string; key?: string }>;

  /**
   * Provision a factory-fresh device. Pass the master secret as `{ mnemonic }`
   * (from generateMnemonic) or `{ entropy }`; a password string still works.
   * masterkey/userkey are written into cfg automatically.
   * Against an `http://` base URL without `allowPlainHttpLogin`: `plain_http_login`, nothing sent.
   */
  initialize(admin: string | { mnemonic: string } | { entropy: Uint8Array }, userPassword: string, cfg?: Record<string, unknown>): Promise<{
    instanceid: string; token: string; csr?: string; genuine?: string; reboot_required?: boolean;
  }>;

  /**
   * Authenticate with the 24-word master secret. `legacy`: device personalised by the v1 Manager.
   * Nothing is remembered for later calls. Against an `http://` base URL without
   * `allowPlainHttpLogin`: `plain_http_login`, nothing sent.
   */
  authorizeMaster(mnemonic: string, scope: HemScope, opts?: { expSeconds?: number; legacy?: boolean; ctx?: TokenCtx | null; usesForce?: boolean } | null): Promise<string>;

  /** Broker MAC data for the paired-authenticator calls; listExtAuth / deleteExtAuth do the round trip. */
  getExtAuthMac(token?: string | null): Promise<ExtAuthMac>;
  /** Authenticators paired with the device. Scope: system:config. */
  listExtAuth(token?: string | null): Promise<Array<{ pid: string; [key: string]: unknown }>>;
  /** Unpair one authenticator on the broker; its keychain entry ('RVhUQUlE' + pid) is deleted with deleteKey(). */
  deleteExtAuth(token: string | null | undefined, pid: string): Promise<unknown>;
  /** Connection test: eight digits pushed to one phone, which shows them. Throws http_409 (pair again), http_429 (once a minute), http_502 (FCM). */
  testExtAuth(token: string | null | undefined, pid: string, code?: string | null): Promise<{ code: string; sent: boolean }>;
  /** Whether any authenticator is paired. No token needed. */
  hasExtAuth(): Promise<boolean>;

  /** Pair a mobile external authenticator. token needs the 'system:config' scope. */
  registerExtAuth(token?: string | null, opts?: {
    /**
     * Called with (qrText, qrPayload). qrText is the exact JSON string to encode
     * into the QR code scanned by the mobile authenticator app.
     */
    onQrCode?: (
      qrText: string,
      qrPayload: { link: string; hash: string; user?: string; email?: string; hostname?: string },
    ) => void;
    /**
     * Called with the code the phone shows (pairingCode of its reply) and its pid,
     * before the device is told. Resolve false to stop: throws `pair_refused`.
     */
    onReply?: (code: string, pid: string) => boolean | Promise<boolean>;
  } & PollOpts): Promise<unknown>;

  /** Scope: keymgmt:list. `returnPubkey` needs the `pubkey_in_list` policy. */
  listKeys(token?: string | null, opts?: { offset?: number; limit?: number; returnPubkey?: boolean }): Promise<HemKeyPage>;
  /**
   * Keys whose description matches `pattern` (bytes, or a string as UTF-8). Scope: keymgmt:search,
   * keymgmt:list or auth:ext:pair; null for an anonymous prefix search of at least 6 bytes.
   */
  searchKeys(token: string | null | undefined, pattern: string | Uint8Array, opts?: {
    match?: 'prefix' | 'suffix' | 'contains'; offset?: number; limit?: number;
    type?: string | null; mode?: HemKeyMode | null; returnPubkey?: boolean;
  }): Promise<HemKeyPage>;
  /** Every key of listKeys(), across pages: `for await`, or `Array.fromAsync(...)`. Scope: keymgmt:list. */
  listKeysAll(token?: string | null, opts?: { returnPubkey?: boolean }): AsyncGenerator<HemKey, void, undefined>;
  /** Every match of searchKeys(), across pages (until a page comes back empty). Scope: as searchKeys. */
  searchKeysAll(token: string | null | undefined, pattern: string | Uint8Array, opts?: {
    match?: 'prefix' | 'suffix' | 'contains'; type?: string | null; mode?: HemKeyMode | null; returnPubkey?: boolean;
  }): AsyncGenerator<HemKey, void, undefined>;
  /** Metadata and public part of one key; never private material. Scope: keymgmt:get, keymgmt:gen or keymgmt:use:<kid>. */
  getKeyPublicInfo(token: string | null | undefined, kid: string): Promise<HemKey>;
  /** Generate a key inside the HEM. Scope: keymgmt:gen. Label 1..64 ASCII, descr up to 128 bytes (255 on FW 1.4).
   *  FW 1.4: nbf / exp, and `policy` - signs only with an approval on one of these phones; only a key that just signs;
   *  the list cannot change, give two or more. On 1.3 these and DESCR_RO throw `fw_unsupported`. */
  createKeyPair(token: string | null | undefined, label: string, type: string, opts?: HemKeyLimits & { descr?: Uint8Array | string | null; mode?: HemKeyMode | null; returnPubkey?: boolean; policy?: { approvers: string[] } | null;
    /** FW 1.4 (DEV-536): attest the new key in the same call; the answer's `attestation` or `attestationError`. */
    attest?: Omit<AttestRequest, 'kid'> | null }): Promise<HemKey>;
  /** Store a public key (exact size for the type). Scope: keymgmt:imp. */
  importPublicKey(token: string | null | undefined, label: string, type: string, pubkey: Uint8Array, opts?: HemKeyLimits & { descr?: Uint8Array | string | null; mode?: HemKeyMode | null }): Promise<{ kid: string }>;
  /** Derive from ECDH with a peer (extKid / pubkey) or, with no peer, from an HMAC parent `kid`. Scope: keymgmt:derive or keymgmt:gen. */
  deriveKey(token: string | null | undefined, label: string, type: string, kid: string, opts?: HemPeerKeyOpts & HemKeyLimits & {
    hkdfSalt?: Uint8Array | string | null; descr?: Uint8Array | string | null; mode?: HemKeyMode | null; returnPubkey?: boolean;
    /** FW 1.4: as createKeyPair; the token also has the block `op` (where the key comes from). */
    attest?: Omit<AttestRequest, 'kid'> | null;
    /** FW 1.4 (DEV-538): hybrid ECDH + ML-KEM-768; the token also holds keymgmt:use:<kem.kid>. */
    kem?: { kid: string; ct: Uint8Array } | null;
  }): Promise<HemKey>;
  /** Change the label, the description, and on FW 1.4 enabled: label null = kept; descr not given = kept, null / '' = removed.
   *  The older form (label, descr) works as before. Scope: keymgmt:upd. */
  updateKey(token: string | null | undefined, kid: string, changes: { label?: string | null; descr?: Uint8Array | string | null; enabled?: boolean }): Promise<void>;
  updateKey(token: string | null | undefined, kid: string, label: string | null, descr?: Uint8Array | string | null): Promise<void>;
  /** FW 1.4: why the module refuses to use a key, read from the key (scope as getKeyPublicInfo). null: the scope, or a token without the approval. */
  whyRefused(token: string | null | undefined, kid: string): Promise<{ reason: 'disabled' | 'not_yet_valid' | 'expired' | 'approval' | null; key: HemKey }>;
  /**
   * ECDSA (raw r ‖ s) or EdDSA signature. `data` is bytes or UTF-8 text; for alg 'ECDSA' the digest.
   * `ctx` (1..255 B) for Ed25519ctx / Ed25519ph / Ed448; `det` for RFC 6979 ECDSA.
   */
  exdsaSign(token: string | null | undefined, kid: string, data: Uint8Array | string, opts?: { alg?: string; ctx?: Uint8Array | string | null; det?: boolean } | null): Promise<Uint8Array>;
  /** The device's `verified`: false for an invalid signature. Other errors throw. */
  exdsaVerify(token: string | null | undefined, kid: string, data: Uint8Array | string, sig: Uint8Array, opts?: { alg?: string; ctx?: Uint8Array | string | null } | null): Promise<boolean>;
  /**
   * ECDH with a peer - `extKid` (stored) or `pubkey` (raw bytes), exactly one, as deriveKey names it.
   * No alg: the raw secret (needs the `raw_ecdh_enabled` policy); 'SHA2-*' / 'SHA3-*': its digest;
   * 'HKDF-SHA2-*': HKDF with hkdfSalt / hkdfCtx (info, not 'encedo-...') / hkdfLen (16..128).
   */
  ecdh(token: string | null | undefined, kid: string, opts: HemPeer & {
    alg?: string | null; hkdfSalt?: Uint8Array | string | null; hkdfCtx?: Uint8Array | string | null; hkdfLen?: number | null;
  }): Promise<Uint8Array>;
  /** One ECDH, 1..8 HKDF outputs; the shared secret never leaves the device. */
  ecdhHkdf(token: string | null | undefined, kid: string, opts: HemPeer & {
    alg?: 'HKDF-SHA2-256' | 'HKDF-SHA2-384' | 'HKDF-SHA2-512'; items: HemHkdfItem[];
  }): Promise<Uint8Array[]>;

  /** `alg` is required with a peer (extKid / pubkey). */
  hmacHash(token: string | null | undefined, kid: string, data: Uint8Array | string, opts?: HemPeerKeyOpts & { alg?: string | null;
    /** FW 1.4, alg KMAC128 / KMAC256: 1..128 bytes. */ customization?: Uint8Array | string | null;
    /** FW 1.4, KMAC: 16..64 bytes of output. */ len?: number | null } | null): Promise<Uint8Array>;
  /** The device's `verified`: false for a wrong MAC. Other errors throw. */
  hmacVerify(token: string | null | undefined, kid: string, data: Uint8Array | string, mac: Uint8Array, opts?: HemPeerKeyOpts & { alg?: string | null; customization?: Uint8Array | string | null } | null): Promise<boolean>;
  /** FW 1.4 (DEV-492): AES-CMAC / AES-GMAC with a stored AES key or an ECDH peer; GMAC returns its iv. Scope: keymgmt:use:<kid>. */
  mac(token: string | null | undefined, kid: string, data: Uint8Array | string, alg: 'AES128-CMAC' | 'AES192-CMAC' | 'AES256-CMAC' | 'AES128-GMAC' | 'AES192-GMAC' | 'AES256-GMAC',
    opts?: HemPeerKeyOpts & HemHkdfOpts): Promise<{ mac: Uint8Array; iv: Uint8Array | null }>;
  /** FW 1.4: verify a CMAC / GMAC tag (16 bytes); a GMAC needs the iv mac() returned. */
  macVerify(token: string | null | undefined, kid: string, data: Uint8Array | string, tag: Uint8Array, alg: string,
    opts?: HemPeerKeyOpts & HemHkdfOpts & { iv?: Uint8Array | null }): Promise<boolean>;
  /** 'AES128-CBC' ... 'AES256-GCM', 'CHACHA20-POLY1305'. */
  cipherEncrypt(token: string | null | undefined, kid: string, data: Uint8Array | string, alg: string, opts?: HemCipherOpts): Promise<HemCipherResult>;
  cipherDecrypt(token: string | null | undefined, kid: string, ciphertext: Uint8Array, alg: string, opts?: HemCipherOpts): Promise<Uint8Array>;
  /** AES key wrap (RFC 3394); data 16..2048 B, a multiple of 8. */
  cipherWrap(token: string | null | undefined, kid: string, data: Uint8Array, opts?: HemWrapOpts): Promise<Uint8Array>;
  cipherUnwrap(token: string | null | undefined, kid: string, wrapped: Uint8Array, opts?: HemWrapOpts): Promise<Uint8Array>;
  /** To a key made in the HEM or an imported public key. */
  mlkemEncaps(token: string | null | undefined, kid: string): Promise<{ alg: string; ss: Uint8Array; ct: Uint8Array }>;
  mlkemDecaps(token: string | null | undefined, kid: string, ct: Uint8Array): Promise<Uint8Array>;
  /** `mode`: 'ML-DSA' (default), 'HashML-DSA-SHA256/384/512' (data = digest), 'ML-DSA-mu' (data = μ, no ctx). */
  mldsaSign(token: string | null | undefined, kid: string, data: Uint8Array | string, opts?: { ctx?: Uint8Array | string | null; mode?: string | null }): Promise<Uint8Array>;
  /** X-Wing (ML-KEM-768 + X25519) to an MLKEM768 key and a CURVE25519 key; one token with both scopes. */
  xwingEncaps(token: string | null | undefined, kid: string, opts: { extKid: string }): Promise<{ alg: string; ss: Uint8Array; ct: Uint8Array }>;
  xwingDecaps(token: string | null | undefined, kid: string, ct: Uint8Array, opts: { extKid: string }): Promise<Uint8Array>;
  /** HPKE (RFC 9180) Base, single shot, to a key in the HEM or to { pubkey, kem } outside it. */
  hpkeSeal(token: string, recipient: { kid: string; extKid?: string | null } | { pubkey: Uint8Array; kem: HemHpkeKem },
    data: Uint8Array | string, opts?: HemHpkeOpts): Promise<{ enc: Uint8Array; ct: Uint8Array; suite: string; kem: string; kdf: string; aead: string }>;
  /** Open with a key pair that has the HPKE flag; suite, info and aad must be the sealer's. */
  hpkeOpen(token: string, kid: string, enc: Uint8Array, ct: Uint8Array, opts?: HemHpkeOpts & { extKid?: string | null }): Promise<Uint8Array>;
  /** HKDF or SP 800-108 (counter) from a stored HMAC SHA2 key; 16..128 bytes out. */
  kdf(token: string | null | undefined, kid: string, alg: 'HKDF' | 'SP800-108', len: number, opts?: { salt?: Uint8Array | string | null; info?: Uint8Array | string | null }): Promise<Uint8Array>;
  /** TOTP / HOTP code of a stored SHA1 seed; keep `step` to refuse replays. */
  otp(token: string | null | undefined, kid: string, opts?: HemOtpOpts): Promise<{ code: string; step: number }>;
  otpVerify(token: string | null | undefined, kid: string, code: string, opts?: HemOtpOpts & { window?: number | null }): Promise<{ verified: boolean; step?: number }>;
  /** 1..8192 bytes from the device DRBG; any valid token (none before personalisation). */
  random(token: string | null, n?: number): Promise<Uint8Array>;
  /** The device's `verified`: false for an invalid signature. Other errors throw. */
  mldsaVerify(token: string | null | undefined, kid: string, data: Uint8Array | string, sign: Uint8Array, opts?: { ctx?: Uint8Array | string | null; mode?: string | null }): Promise<boolean>;

  deleteKey(token: string | null | undefined, kid: string): Promise<void>;

  /** FW 1.4: the firmware the module runs, read once (getVersion() refreshes it); null when fwv holds no number. */
  firmware(opts?: { refresh?: boolean }): Promise<FirmwareVersion | null>;
  /** No token needed; a valid one adds sd_csd / sd_cid on an initialised PPA. */
  getVersion(opts?: { timeoutMs?: number; signal?: AbortSignal; token?: string | null }): Promise<{
    hwv: string; fwv: string; fwk: string; fws: string; fwc?: string;
    blv?: string; blk?: string; bls?: string; blc?: string; uis?: string; sd_csd?: string; sd_cid?: string;
    /** FW 1.4: true in an R&D build, absent in a release. */
    development?: boolean;
  }>;
  getStatus(opts?: { timeoutMs?: number; signal?: AbortSignal }): Promise<Record<string, unknown>>;
  /** Scope: system:config, logger:get or auth:ext:pair. */
  getConfig(token?: string | null): Promise<Record<string, unknown>>;
  /** Change the everyday password. Sends the key it derives to, plus a proof of ECDH; the 24 words are untouched.
   *  A password-issued token (role U) needs `currentPassword` (firmware DEV-519); a token of the 24 words (role M) does not.
   *  Against an `http://` base URL without `allowPlainHttpLogin`: `plain_http_login`, nothing sent. */
  setUserPassword(token: string | null | undefined, newPassword: string, opts?: { currentPassword?: string }): Promise<unknown>;
  setConfig(token: string | null | undefined, cfg: Record<string, unknown>): Promise<{ updated: boolean }>;
  /** Key storage reclaim report, a dry run. Scope: system:config. */
  defragCheck(token?: string | null): Promise<{ used: number; keys: number; deleted: number; deleted_size: number; invalid: number;
    duplicates: number; reclaimable: boolean; reclaimable_size: number; reserved: string }>;
  /** Start the reclaim at the next boot; `started`: the device restarts in ~2 s. 409 (report in err.data): unreadable records. */
  defragStart(token?: string | null): Promise<{ started: boolean; report: Record<string, unknown> | null }>;
  /** Before personalisation, no token: start HTTPS (`tls`) and, on an EPA, derive the attestation key (`att`). Once per power-up each. */
  /** `att.crt`: the HEM attestation certificate (DER, ≤2048 B); the device answers `match`.
   *  In practice: sent by the host system (OpenWrt inject) while its firewall keeps the external interface closed; no application reaches a module in that state. */
  bootstrap(parts: { tls?: Record<string, unknown> | null; att?: { seed: Uint8Array; epoch: number; crt?: Uint8Array | null } | null }): Promise<{ csr: Uint8Array | null; match: boolean | null }>;

  /** Scope: system:config, system:upgrade or system:shutdown (none before personalisation). */
  reboot(token?: string | null): Promise<unknown>;
  /** Scope: system:config or system:shutdown. */
  shutdown(token?: string | null): Promise<unknown>;
  /** Scope: system:config (none before personalisation). 409 while a run is in progress. */
  selftest(token?: string | null): Promise<unknown>;

  /** Restarts the device into the bootloader's USB mode. Scope: system:upgrade or system:config. In practice: service and recovery. */
  rebootToUsbMode(token?: string | null): Promise<void>;
  /** Sent as firmware.bin or firmware.hex (Intel HEX told by its first byte, or `format`). */
  uploadFirmware(token: string | null | undefined, bytes: Uint8Array, opts?: {
    format?: 'bin' | 'hex';
    /** (loaded, total) in bytes; browser only. */
    onProgress?: (loaded: number, total: number) => void;
    signal?: AbortSignal;
  }): Promise<void>;
  /** null while the device is still checking (it answers 201/202); true once it passed (200, no body); 406 thrown when it failed. Scope: system:upgrade or system:config. */
  checkFirmware(token?: string | null, opts?: { signal?: AbortSignal }): Promise<true | FirmwareChallenge | null>;
  /** Poll checkFirmware() until done: true (FW 1.3) or the challenge for the broker (1.4). Rejects with `timeout`, `aborted`, or the device's 4xx. */
  waitFirmwareCheck(token?: string | null, opts?: PollOpts): Promise<true | FirmwareChallenge>;
  /** Scope: system:upgrade or system:config. */
  /** FW 1.3: GET install_fw. FW 1.4: POST with the broker's `approval`; without it `fw_approval_required`. */
  installFirmware(token?: string | null, opts?: { approval?: { iss: string; response: string } | null }): Promise<unknown>;
  /** Install what waitFirmwareCheck() passed: true at once (1.3), a challenge through the broker (1.4), within 60 s. */
  installCheckedFirmware(token: string | null | undefined, check: true | FirmwareChallenge): Promise<unknown>;
  /** Sent as webroot.tar, the only name the device takes. */
  uploadUi(token: string | null | undefined, bytes: Uint8Array, opts?: {
    onProgress?: (loaded: number, total: number) => void;
    signal?: AbortSignal;
  }): Promise<void>;
  /** As checkFirmware(); the device reports the result once, the next call starts a new check. */
  checkUi(token?: string | null, opts?: { signal?: AbortSignal }): Promise<true | null>;
  waitUiCheck(token?: string | null, opts?: PollOpts): Promise<true>;
  /** Scope: system:upgrade or system:config. */
  installUi(token?: string | null): Promise<unknown>;

  /** Scope: storage:disk<N> - the disk is the one in the scope. */
  lockStorage(token: string): Promise<unknown>;
  /** Without mode: writable with a ':rw' scope, else read-only. */
  unlockStorage(token: string, opts?: { mode?: 'ro' | 'rw' | null }): Promise<void>;

  /** The device log key; with `nonce` (32..64 bytes) its signature proves possession now. Scope: logger:get. */
  getLoggerKey(token?: string | null, opts?: { nonce?: Uint8Array | null }): Promise<{ key: string; nonce: string; nonce_signed: string }>;
  /** Downloadable log files (the one being written is `current`, not listed). Scope: logger:get. */
  listLogFiles(token?: string | null, opts?: { offset?: number; limit?: number }): Promise<{
    id: string[]; offset: number; total: number; listed: number; oldest?: string; newest?: string; current?: string;
  }>;
  /** One log file as text; the one being written is HTTP 409. Scope: logger:get. */
  getLogFile(token: string | null | undefined, id: string): Promise<string>;

  /** Install the certificate Broker.provisioning() issued (PPA). 406: a certificate is already stored (or not for this chip); 409: initialised.
   *  In practice: a factory step (PPA production); a module in the field already has its certificate. */
  installProvisioning(cert: Record<string, unknown>, token?: string | null): Promise<unknown>;
  /** Provision a PPA whose attestation has no `crt` but a `csr` and `key`; null otherwise (provisioned, or an EPA).
   *  In practice: the factory flow in one call (attestation, broker, install). */
  provision(token?: string | null): Promise<Record<string, unknown> | null>;
  /** Register `<prefix>.ence.do` and install the TLS block. Scope: system:config. */
  registerDomain(token: string | null | undefined, prefix: string, opts?: { ip?: string | null; cname?: string | null; newCertificate?: boolean; pollInterval?: number; pollTimeout?: number; onPending?: (status: string) => void; signal?: AbortSignal }): Promise<Record<string, unknown>>;
  /** Prove the log key with a fresh nonce, fetch one file and verify it. Scope: logger:get. */
  verifyLogFile(token: string | null | undefined, id: string): Promise<LogVerification & { keyProven: boolean; text: string }>;

  clearCache(): void;

  /** Cached scopes and when each stops working — the tokens themselves stay inside. */
  readonly tokens: Array<{ scope: HemScope; exp: number }>;
  /** Forget the remembered password (session key of this device boot) and all JWT tokens (call on logout). */
  clearKeys(): void;
}

/** SHA-256 of the DER of the Encedo Root CA, pinned by Attest.verifyDevice(). */
export declare const ENCEDO_ROOT_SHA256: string;
/** SHA-256 of the DER of the device CAs (Encedo Custody CA, Encedo EPA Custody CA), pinned by Attest.verifyDevice(). */
export declare const ENCEDO_DEVICE_CA_SHA256: readonly string[];

export interface AttestRequest {
  nonce: Uint8Array;
  aud: string;
  kid?: string;
  includeMetadata?: boolean;
  /** {} = signature PoP; verifierEphPub = ECDH-MAC; ciphertext = ML-KEM MAC; enc = HPKE export. */
  popArgs?: { verifierEphPub?: Uint8Array; ciphertext?: Uint8Array; enc?: Uint8Array };
  /** FW 1.4 (DEV-542): only these blocks in the token; key / metadata need kid, assurance not with device. */
  scope?: AttestScope[];
}

/** A block an attestation can be limited to (FW 1.4). */
export type AttestScope = 'key' | 'assurance' | 'device' | 'auth' | 'metadata' | 'host';

/** A key type a PoP method takes: 'ecdh' NIST / secp256k1 / X25519 / X448, 'kem' ML-KEM, 'hpke' the HPKE-mode types. */
export type AttestEcdhType = 'SECP256R1' | 'SECP384R1' | 'SECP521R1' | 'SECP256K1' | 'CURVE25519' | 'CURVE448';
export type AttestKemType = 'MLKEM512' | 'MLKEM768' | 'MLKEM1024';
export type AttestHpkeType = 'SECP256R1' | 'SECP384R1' | 'SECP521R1' | 'CURVE25519' | 'CURVE448' | AttestKemType;
export type AttestPopMethod = 'sig' | 'ecdh' | 'kem' | 'hpke';

/** What Attest.prepare() keeps for Attest.verify(). The verifier's secrets in it are non-extractable CryptoKeys (secp256k1: a closure). Opaque beyond aud / nonce / kid / pop. */
export interface AttestState {
  aud: string;
  nonce: Uint8Array;
  kid: string | null;
  pop: AttestPopMethod | null;
  /** The key type, for 'ecdh' / 'kem' / 'hpke'. */
  type?: string;
  /** The older name of type ('ecdh'). */
  curve?: string;
  /** 'kem' / 'hpke': the public key the PoP was made for; the token must name it. */
  pubkey?: Uint8Array;
  ephPriv?: CryptoKey | ((peer: Uint8Array) => Uint8Array);
  ephPub?: Uint8Array;
  macKey?: CryptoKey;
  ctHash?: Uint8Array;
  hpke?: object;
}

export interface AttestVerification {
  /** Every check passed - a PoP that could not be checked here ('pop_unsupported') is not ok. */
  ok: boolean;
  /** Names of the failed checks: format, alg, typ, jwk, kid, signature, iss, times, jti, device, aud, nonce, key, pop, pop_unsupported, auth, org, age.
   *  'key': another kid - or, for 'kem' / 'hpke', another public key - than the challenge's. */
  failed: string[];
  /** Past exp + leeway; reported, not failed. */
  expired: boolean;
  /** SHA-1 / SHA-256 of the device key, hex: what the manufacturer registry is keyed by. */
  skid: string | null;
  skid256: string | null;
  /** The device key, 04 || x || y, for verifyDevice(). */
  point: Uint8Array | null;
  header: Record<string, any> | null;
  claims: Record<string, any> | null;
  pop: { method: 'signature' | 'mac' | 'export' | null; result: 'ok' | 'fail' | 'unsupported' | 'none' };
  /** The login context of the token behind the request (FW 1.3, DEV-511); null without one. */
  auth: AttestAuth | null;
  /** FW 1.4: the blocks the token was limited to (its `scope` claim); null for a token of everything. */
  scope: AttestScope[] | null;
}

/** The `auth` block of an attestation, read out: how the token was obtained, signed by the device. */
export interface AttestAuth {
  /** 'pwd' passphrase, 'ext' paired authenticator app. */
  method: 'pwd' | 'ext';
  /** The token's iat. */
  iat: number;
  /** Seconds since the login started, from the device uptime (ext: since the request to the app). */
  age: number;
  /** Attestation iat - age, on the device clock (trusted only when trustedTime). */
  authTime: number;
  /** The Origin of the login request; null when there was none. */
  org: string | null;
  /** What the app declared (ext only): v, lock, uva, aos, app, hw, ... - signed by the app, not interpreted by the device. */
  actx: Record<string, any> | null;
  /** ext only: the authenticator's KID, hex lowercase. */
  akid: string | null;
  /** trusted_ts on and the RTC set: iat / authTime come from a trusted clock. */
  trustedTime: boolean;
  /** FW 1.4: the token's ctx as it was asked for (ext: as the app approved it). */
  ctx: TokenCtx | null;
  /** FW 1.4: the end of the token (ctx.t is only its limit). */
  exp: number | null;
  /** FW 1.4, a token with ctx.u: the uses left after this request. */
  left: number | null;
}

/** Claims of a device access token (jwtParse()); org / upt / v / actx since FW 1.3 (DEV-511). */
export interface HemTokenClaims {
  scope: string | string[];
  /** 'U' / 'M', or base64 of the app KID for a token from an authenticator. */
  sub: string;
  iat: number;
  exp: number;
  jti: string;
  /** What the client asked for and the user approved: a text, or on firmware 1.4 an object. */
  ctx?: TokenCtx;
  /** The Origin header of the login request. */
  org?: string;
  /** Device uptime (s) when the login started. */
  upt?: number;
  /** Version of the login context: 1. */
  v?: number;
  /** authorizeRemote only: the context the app declared. */
  actx?: Record<string, any>;
}

/** attest.encedo.com's verdict (POST /v1/device/validate). The fields after `expired` come only with a challenge. */
export interface AttestValidation {
  status: 'valid' | 'valid_unverified' | 'invalid';
  /** Past exp; with a challenge reported, not failed (freshness comes from the challenge). */
  expired?: boolean;
  /** The challenge was unknown, expired or used. */
  challenge?: 'unknown';
  /** Which PoP was checked. */
  pop?: 'signature' | 'mac' | 'export' | 'none';
  /** Hex SHA-1 of 04 || x || y of the device key. */
  skid?: string;
  /** The token's key block: kid, type, pubkey (base64, the key.pubkey.primary form). */
  key?: { kid: string; type: string; pubkey: string };
  /** base64, when the challenge had one. */
  bind?: string;
}

/**
 * HPKE (RFC 9180) Base mode sender, export only: SetupBaseS(pkR, info) then Export(exporterContext, length).
 * KEMs as hpkeSeal() names them, without X-Wing; NIST keys may be compressed. X448 / ML-KEM need them in
 * WebCrypto (Node 24.7+, no browser so far), else HemError 'unsupported'. `aead` only names the suite (default export-only).
 */
export declare function hpkeSendExport(recipient: { pubkey: Uint8Array; kem: 'DHKEM-P256' | 'DHKEM-P384' | 'DHKEM-P521' | 'DHKEM-X25519' | 'DHKEM-X448' | 'MLKEM512' | 'MLKEM768' | 'MLKEM1024' },
  info: Uint8Array | string, exporterContext: Uint8Array | string, length: number,
  opts?: { kdf?: 'HKDF-SHA256' | 'HKDF-SHA384' | 'HKDF-SHA512' | null; aead?: 'AES128-GCM' | 'AES256-GCM' | 'CHACHA20-POLY1305' | 'EXPORT_ONLY' }): Promise<{ enc: Uint8Array; secret: Uint8Array }>;

/**
 * Attestation, in three levels: verify() (the token and its PoP, no network),
 * verifyDevice() (the device certificate chains to the pinned Encedo root),
 * validate() (attest.encedo.com: registry and revocation; with challenge() every PoP).
 */
export declare class Attest {
  constructor(url?: string, opts?: { debug?: boolean });
  readonly url: string;
  /** A challenge checked here: `request` for hem.attest(), `state` for verify(). PoP 'sig' (type from the token), 'ecdh' (type),
   *  'kem' / 'hpke' (type and pubkey, as the HEM gives it). X448 / ML-KEM missing from the runtime: HemError 'unsupported' - use challenge(). */
  static prepare(args: { aud: string; kid?: string | null; includeMetadata?: boolean; pop?: AttestPopMethod | null; scope?: AttestScope[] | null;
    type?: AttestEcdhType | AttestKemType | AttestHpkeType | null; pubkey?: Uint8Array | null;
    /** The older name of type. */ curve?: AttestEcdhType | null }): Promise<{ request: AttestRequest; state: AttestState }>;
  /** Level 1. PoP checked here: signatures of P-256/384/521, secp256k1, Ed25519, Ed448 and ML-DSA; ECDH-MAC of P-256/384/521, secp256k1,
   *  X25519, X448; KEM-MAC of ML-KEM; HPKE export. Ed448 / ML-DSA missing from the runtime: 'pop_unsupported'. */
  static verify(jwt: string | { attestation: string }, state?: AttestState | null, opts?: { now?: number; leeway?: number;
    /** Fail 'auth' without a login context. */ requireAuth?: boolean;
    /** Fail 'org' unless the login came from this Origin (exact). */ org?: string | null;
    /** Fail 'age' when the login started longer ago (s). */ maxAge?: number | null }): Promise<AttestVerification>;
  /** Level 1_ext. CA certificates from pki() unless `cas` is given; dates and revocation are not checked here.
   *  The device certificate must be issued by a device CA (`deviceCaSha256`), else 'not_device'. */
  verifyDevice(point: Uint8Array, crt: string | Uint8Array, opts?: { cas?: Array<string | Uint8Array> | null; rootSha256?: string;
    deviceCaSha256?: readonly string[] }): Promise<{
    ok: boolean; chain: string[]; reason?: 'certificate' | 'key' | 'issuer' | 'signature' | 'not_device' | 'root';
  }>;
  /** Level 2 with a challenge: attest.encedo.com makes the request (pass `request` to hem.attest()) and checks every PoP in validate().
   *  Lives 300 s, used once; http_429 per-IP limit, http_503 too many open. `bind`: 1..64 B bound into the nonce, echoed by validate(). */
  challenge(args: { aud: string; kid?: string | null; pop?: AttestPopMethod | null; type?: AttestEcdhType | AttestKemType | AttestHpkeType | null;
    pubkey?: Uint8Array | null; bind?: Uint8Array | null; includeMetadata?: boolean }): Promise<{ challenge: string; expires: number; request: AttestRequest }>;
  /** Level 2: attest.encedo.com's verdict; with `challenge` also nonce, aud, the key and its PoP (the challenge is used up). */
  validate(jwt: string | { attestation: string }, opts?: { crt?: string | Uint8Array | null; challenge?: string | null }): Promise<AttestValidation>;
  /** Whether Encedo knows the device key (SKID, 40 or 64 hex). */
  skidKnown(skid: string): Promise<boolean>;
  /** The Encedo CA certificates, fetched once. */
  pki(): Promise<Array<{ subject: string; issuer: string; not_after: number; sha256: string; pem: string }>>;
}

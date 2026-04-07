import sodium from "libsodium-wrappers-sumo";

const IDENTITY_STORAGE_KEY = "secure-im.identity";
const PEER_KEYS_STORAGE_KEY = "secure-im.peer-keys";

let sodiumReady = null;

async function getSodium() {
  if (!sodiumReady) {
    sodiumReady = sodium.ready.then(() => sodium);
  }
  return sodiumReady;
}

function b64u(bytes) {
  const s = sodium.to_base64(bytes, sodium.base64_variants.URLSAFE_NO_PADDING);
  return s;
}

function fromB64u(str) {
  return sodium.from_base64(str, sodium.base64_variants.URLSAFE_NO_PADDING);
}

function toHex(bytes) {
  return sodium.to_hex(bytes);
}

function hashFingerprint(bytes) {
  const h = sodium.crypto_generichash(32, bytes);
  const hex = toHex(h);
  // Group as XXXX-XXXX-... for readability.
  return hex.match(/.{1,4}/g).join("-");
}

function loadJson(key, fallback) {
  try {
    const raw = window.localStorage.getItem(key);
    if (!raw) return fallback;
    return JSON.parse(raw);
  } catch {
    return fallback;
  }
}

function saveJson(key, value) {
  window.localStorage.setItem(key, JSON.stringify(value));
}

export class E2EEEngine {
  constructor({ usernameGetter } = {}) {
    this.sodium = null;
    this.identity = null;
    this.sessions = new Map(); // convId -> { txKey, rxKey, sendCounter, lastRecvCounter, seenMsgIds:Set }
    this.usernameGetter =
      usernameGetter ||
      (() => {
        throw new Error("usernameGetter not set");
      });
    this.peerKeyFingerprints = loadJson(PEER_KEYS_STORAGE_KEY, {}); // username -> { identityPkB64, fingerprint, changed }
  }

  async init() {
    this.sodium = await getSodium();
    await this.loadOrCreateIdentity();
  }

  async loadOrCreateIdentity() {
    const existing = loadJson(IDENTITY_STORAGE_KEY, null);
    if (existing?.publicKeyB64 && existing?.secretKeyB64 && existing?.fingerprint) {
      this.identity = existing;
      return;
    }
    const kp = this.sodium.crypto_kx_keypair();
    const pubB64 = b64u(kp.publicKey);
    const secB64 = b64u(kp.privateKey);
    const fingerprint = hashFingerprint(kp.publicKey);
    const ident = {
      publicKeyB64: pubB64,
      secretKeyB64: secB64,
      fingerprint
    };
    saveJson(IDENTITY_STORAGE_KEY, ident);
    this.identity = ident;
  }

  getIdentityPublicKeyB64() {
    if (!this.identity) throw new Error("Identity not initialized");
    return this.identity.publicKeyB64;
  }

  getIdentityFingerprint() {
    if (!this.identity) throw new Error("Identity not initialized");
    return this.identity.fingerprint;
  }

  /**
   * convId is symmetric between two users based on usernames.
   */
  conversationIdFor(userA, userB) {
    return [userA, userB].sort().join("|");
  }

  /**
   * Determine deterministic crypto_kx roles from usernames
   * so both parties derive the same keys without extra signaling.
   */
  roleForConversation(myUsername, peerUsername) {
    return myUsername < peerUsername ? "client" : "server";
  }

  /**
   * Derive or load symmetric keys for a conversation using libsodium crypto_kx.
   */
  deriveSession(myUsername, peerUsername, peerIdentityPkB64) {
    if (!this.identity) throw new Error("Identity not initialized");
    const convId = this.conversationIdFor(myUsername, peerUsername);
    const existing = this.sessions.get(convId);
    if (existing) return existing;

    const myPk = fromB64u(this.identity.publicKeyB64);
    const mySk = fromB64u(this.identity.secretKeyB64);
    const peerPk = fromB64u(peerIdentityPkB64);

    const role = this.roleForConversation(myUsername, peerUsername);
    let rx, tx;
    if (role === "client") {
      const keys = this.sodium.crypto_kx_client_session_keys(myPk, mySk, peerPk);
      rx = keys.sharedRx;
      tx = keys.sharedTx;
    } else {
      const keys = this.sodium.crypto_kx_server_session_keys(myPk, mySk, peerPk);
      rx = keys.sharedRx;
      tx = keys.sharedTx;
    }

    const sess = {
      convId,
      txKey: tx,
      rxKey: rx,
      sendCounter: 0,
      lastRecvCounter: -1,
      seenMsgIds: new Set()
    };
    this.sessions.set(convId, sess);
    return sess;
  }

  /**
   * Track peer identity key changes for UI warnings.
   */
  notePeerIdentity(username, identityPkB64) {
    const pkBytes = fromB64u(identityPkB64);
    const fp = hashFingerprint(pkBytes);
    const prev = this.peerKeyFingerprints[username];
    const changed =
      !!prev && prev.identityPkB64 && prev.identityPkB64 !== identityPkB64;
    const record = {
      identityPkB64,
      fingerprint: fp,
      changed
    };
    this.peerKeyFingerprints[username] = record;
    saveJson(PEER_KEYS_STORAGE_KEY, this.peerKeyFingerprints);
    return record;
  }

  getPeerKeyInfo(username) {
    return this.peerKeyFingerprints[username] || null;
  }

  /**
   * Encrypt a JSON-serializable payload for a peer.
   * Returns { header, body } matching server schema.
   */
  encryptFor({
    toUsername,
    toIdentityPkB64,
    type = "MSG",
    logicalContent,
    ttlMs
  }) {
    const me = this.usernameGetter();
    if (!me) throw new Error("Not logged in");

    const now = Date.now();
    const convId = this.conversationIdFor(me, toUsername);
    const sess = this.deriveSession(me, toUsername, toIdentityPkB64);
    sess.sendCounter += 1;

    const msgId = this.sodium.to_hex(
      this.sodium.randombytes_buf(12)
    );

    const header = {
      msgId,
      convId,
      from: me,
      to: toUsername,
      sentAtMs: now,
      expiresAtMs: ttlMs ? now + ttlMs : undefined,
      counter: sess.sendCounter,
      type
    };

    const plaintextJson = JSON.stringify({
      v: 1,
      content: logicalContent
    });
    const plaintextBytes = this.sodium.from_string(plaintextJson);
    const adJson = JSON.stringify({
      msgId: header.msgId,
      convId: header.convId,
      from: header.from,
      to: header.to,
      counter: header.counter,
      type: header.type,
      sentAtMs: header.sentAtMs,
      expiresAtMs: header.expiresAtMs ?? null
    });
    const adBytes = this.sodium.from_string(adJson);

    const nonce = this.sodium.randombytes_buf(
      this.sodium.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES
    );
    const ct = this.sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(
      plaintextBytes,
      adBytes,
      null,
      nonce,
      sess.txKey
    );

    return {
      header,
      body: {
        nonceB64: b64u(nonce),
        ctB64: b64u(ct)
      }
    };
  }

  /**
   * Decrypt an incoming ciphertext.
   * Returns { plaintext, header } or null if replay/duplicate/failed.
   */
  decryptIncoming({ header, body, fromIdentityPkB64 }) {
    const me = this.usernameGetter();
    if (!me) throw new Error("Not logged in");

    const convId = this.conversationIdFor(header.from, header.to);
    const sess = this.deriveSession(me, header.from, fromIdentityPkB64);

    // Replay / de-dup protection.
    if (sess.seenMsgIds.has(header.msgId)) return null;
    if (header.counter <= sess.lastRecvCounter) return null;

    const nonce = fromB64u(body.nonceB64);
    const ct = fromB64u(body.ctB64);

    const adJson = JSON.stringify({
      msgId: header.msgId,
      convId: header.convId,
      from: header.from,
      to: header.to,
      counter: header.counter,
      type: header.type,
      sentAtMs: header.sentAtMs,
      expiresAtMs: header.expiresAtMs ?? null
    });
    const adBytes = this.sodium.from_string(adJson);

    let plaintextBytes;
    try {
      plaintextBytes = this.sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(
        null,
        ct,
        adBytes,
        nonce,
        sess.rxKey
      );
    } catch {
      return null;
    }

    const plaintextJson = this.sodium.to_string(plaintextBytes);
    let payload;
    try {
      payload = JSON.parse(plaintextJson);
    } catch {
      return null;
    }

    sess.seenMsgIds.add(header.msgId);
    sess.lastRecvCounter = header.counter;

    return {
      header,
      plaintext: payload
    };
  }
}


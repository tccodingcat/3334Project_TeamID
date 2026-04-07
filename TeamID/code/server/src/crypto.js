import crypto from "node:crypto";
import { CONFIG } from "./config.js";

export function b64url(buf) {
  return Buffer.from(buf)
    .toString("base64")
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replaceAll("=", "");
}

export function randomToken(bytes = 32) {
  return b64url(crypto.randomBytes(bytes));
}

export function timingSafeEqualStr(a, b) {
  const ab = Buffer.from(String(a));
  const bb = Buffer.from(String(b));
  if (ab.length !== bb.length) return false;
  return crypto.timingSafeEqual(ab, bb);
}

// Password hashing: scrypt with per-user salt.
export function hashPassword(password, saltB64) {
  const salt = Buffer.from(saltB64, "base64");
  const key = crypto.scryptSync(password, salt, 32, {
    N: 1 << 15,
    r: 8,
    p: 1,
    maxmem: 64 * 1024 * 1024
  });
  return key.toString("base64");
}

export function newSaltB64() {
  return crypto.randomBytes(16).toString("base64");
}

// AES-256-GCM for encrypting server-stored secrets (e.g., OTP secret).
function serverKey() {
  return crypto
    .createHash("sha256")
    .update(CONFIG.serverSecret, "utf8")
    .digest();
}

export function encryptServerSecret(plaintextUtf8) {
  const key = serverKey();
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const ct = Buffer.concat([
    cipher.update(plaintextUtf8, "utf8"),
    cipher.final()
  ]);
  const tag = cipher.getAuthTag();
  return {
    ivB64: iv.toString("base64"),
    ctB64: ct.toString("base64"),
    tagB64: tag.toString("base64")
  };
}

export function decryptServerSecret({ ivB64, ctB64, tagB64 }) {
  const key = serverKey();
  const iv = Buffer.from(ivB64, "base64");
  const ct = Buffer.from(ctB64, "base64");
  const tag = Buffer.from(tagB64, "base64");
  const decipher = crypto.createDecipheriv("aes-256-gcm", key, iv);
  decipher.setAuthTag(tag);
  const pt = Buffer.concat([decipher.update(ct), decipher.final()]);
  return pt.toString("utf8");
}


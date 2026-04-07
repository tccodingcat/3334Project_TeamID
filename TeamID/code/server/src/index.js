import fs from "node:fs";
import path from "node:path";
import https from "node:https";

import cors from "cors";
import express from "express";
import helmet from "helmet";
import rateLimit from "express-rate-limit";
import { Server as SocketIOServer } from "socket.io";
import { authenticator } from "otplib";
import { nanoid } from "nanoid";
import { z } from "zod";

import { CONFIG } from "./config.js";
import { initDb } from "./db.js";
import { loadOrCreateTlsCert } from "./tls.js";
import {
  decryptServerSecret,
  encryptServerSecret,
  hashPassword,
  newSaltB64
} from "./crypto.js";
import { createSession, requireUser } from "./auth.js";
import {
  IdentityPkB64Schema,
  OtpSchema,
  PasswordSchema,
  UsernameSchema,
  zodErrorToMessage
} from "./validate.js";

function ensureDir(p) {
  fs.mkdirSync(p, { recursive: true });
}

function safeJsonParse(str) {
  try {
    return JSON.parse(str);
  } catch {
    return null;
  }
}

function clampExpiry(db, expiresAtMs) {
  const now = db.nowMs();
  const max = now + CONFIG.queuedRetentionMs;
  const v = typeof expiresAtMs === "number" ? expiresAtMs : max;
  return Math.min(Math.max(v, now + 1000), max);
}

const RegisterSchema = z.object({
  username: UsernameSchema,
  password: PasswordSchema,
  identityPkB64: IdentityPkB64Schema
});

const LoginSchema = z.object({
  username: UsernameSchema,
  password: z.string().min(1).max(128),
  otp: OtpSchema
});

const SendFriendReqSchema = z.object({
  toUsername: UsernameSchema
});

const FriendReqActionSchema = z.object({
  requestId: z.string().min(6).max(80),
  action: z.enum(["accept", "decline", "cancel"])
});

const BlockSchema = z.object({
  username: UsernameSchema,
  blocked: z.boolean()
});

const RemoveFriendSchema = z.object({
  username: UsernameSchema
});

const UpdateIdentitySchema = z.object({
  identityPkB64: IdentityPkB64Schema,
  otp: OtpSchema
});

const SendCiphertextSchema = z.object({
  toUsername: UsernameSchema,
  header: z.object({
    msgId: z.string().min(8).max(128),
    convId: z.string().min(8).max(128),
    from: UsernameSchema,
    to: UsernameSchema,
    sentAtMs: z.number().int().nonnegative(),
    expiresAtMs: z.number().int().nonnegative().optional(),
    counter: z.number().int().nonnegative(),
    type: z.enum(["MSG", "ACK", "HS_INIT", "HS_RESP"])
  }),
  body: z.object({
    nonceB64: z.string().min(8).max(1024),
    ctB64: z.string().min(8).max(CONFIG.maxMsgBytes * 2)
  })
});

function ok(res, data) {
  res.json({ ok: true, ...data });
}

function bad(res, status, msg) {
  res.status(status).json({ ok: false, error: msg });
}

const db = await initDb();

ensureDir(CONFIG.dataDir);
const tls = loadOrCreateTlsCert();

const app = express();
app.disable("x-powered-by");
app.use(
  helmet({
    contentSecurityPolicy: false
  })
);
app.use(express.json({ limit: "256kb" }));
app.use(
  cors({
    origin: (origin, cb) => {
      if (!origin) return cb(null, true);
      if (CONFIG.allowedOrigins.includes(origin)) return cb(null, true);
      return cb(new Error("CORS blocked"));
    },
    credentials: true
  })
);

app.use(
  rateLimit({
    windowMs: 60_000,
    limit: 120,
    standardHeaders: "draft-7",
    legacyHeaders: false
  })
);

app.get("/api/health", (req, res) => ok(res, { timeMs: db.nowMs() }));

app.post("/api/register", (req, res) => {
  const parsed = RegisterSchema.safeParse(req.body);
  if (!parsed.success) return bad(res, 400, zodErrorToMessage(parsed.error));
  const { username, password, identityPkB64 } = parsed.data;

  if (db.getUserByUsername(username))
    return bad(res, 409, "Username already exists");

  const salt = newSaltB64();
  const pwHash = hashPassword(password, salt);
  const totpSecret = authenticator.generateSecret();
  const totpEnc = encryptServerSecret(totpSecret);

  db.createUser({
    id: nanoid(),
    username,
    pw_salt_b64: salt,
    pw_hash_b64: pwHash,
    totp_secret_enc_json: JSON.stringify(totpEnc),
    identity_pk_b64: identityPkB64
  });

  // Enrollment secret is shown once at registration.
  const otpauth = authenticator.keyuri(username, "COMP3334 Secure IM", totpSecret);
  ok(res, { username, otpauth, totpSecret });
});

app.post("/api/login", (req, res) => {
  const parsed = LoginSchema.safeParse(req.body);
  if (!parsed.success) return bad(res, 400, zodErrorToMessage(parsed.error));
  const { username, password, otp } = parsed.data;

  const user = db.getUserByUsername(username);
  if (!user) return bad(res, 401, "Invalid credentials");

  const pwHash = hashPassword(password, user.pw_salt_b64);
  if (pwHash !== user.pw_hash_b64) return bad(res, 401, "Invalid credentials");

  const totpEnc = safeJsonParse(user.totp_secret_enc_json);
  if (!totpEnc) return bad(res, 500, "Server OTP config error");
  const totpSecret = decryptServerSecret(totpEnc);
  const okOtp = authenticator.check(otp, totpSecret);
  if (!okOtp) return bad(res, 401, "Invalid OTP");

  const session = createSession(db, user.id);
  ok(res, {
    token: session.token,
    expiresAtMs: session.expires_at_ms,
    me: { username: user.username, identityPkB64: user.identity_pk_b64 }
  });
});

app.post("/api/logout", requireUser(db), (req, res) => {
  db.deleteSession(req.sessionToken);
  ok(res, {});
});

app.get("/api/me", requireUser(db), (req, res) => {
  const user = db.getUserById(req.user.id);
  ok(res, {
    me: { username: user.username, identityPkB64: user.identity_pk_b64 }
  });
});

app.get("/api/users/search", requireUser(db), (req, res) => {
  const q = String(req.query.q || "").trim();
  if (q.length < 1) return ok(res, { users: [] });
  const users = db
    .listUsersByPrefix(q, 10)
    .filter((u) => u.username !== req.user.username)
    .map((u) => ({
      username: u.username,
      identityPkB64: u.identity_pk_b64
    }));
  ok(res, { users });
});

app.get("/api/friends", requireUser(db), (req, res) => {
  ok(res, {
    friends: db.listFriends(req.user.id).map((f) => ({
      username: f.username,
      identityPkB64: f.identity_pk_b64
    }))
  });
});

app.post("/api/friends/remove", requireUser(db), (req, res) => {
  const parsed = RemoveFriendSchema.safeParse(req.body);
  if (!parsed.success) return bad(res, 400, zodErrorToMessage(parsed.error));
  const other = db.getUserByUsername(parsed.data.username);
  if (!other) return bad(res, 404, "User not found");
  db.removeFriend(req.user.id, other.id);
  ok(res, {});
});

app.get("/api/friend-requests", requireUser(db), (req, res) => {
  const fr = db.listFriendRequestsForUser(req.user.id).map((r) => ({
    id: r.id,
    fromUsername: r.from_username,
    toUsername: r.to_username,
    status: r.status,
    updatedAtMs: r.updated_at_ms
  }));
  ok(res, { requests: fr });
});

app.post("/api/friend-requests/send", requireUser(db), (req, res) => {
  const parsed = SendFriendReqSchema.safeParse(req.body);
  if (!parsed.success) return bad(res, 400, zodErrorToMessage(parsed.error));
  const to = db.getUserByUsername(parsed.data.toUsername);
  if (!to) return bad(res, 404, "User not found");
  if (to.id === req.user.id) return bad(res, 400, "Cannot add yourself");
  if (db.isBlocked(to.id, req.user.id) || db.isBlocked(req.user.id, to.id))
    return bad(res, 403, "Blocked");
  if (db.areFriends(req.user.id, to.id)) return bad(res, 409, "Already friends");
  if (db.getPendingFriendRequest(req.user.id, to.id))
    return bad(res, 409, "Request already pending");
  db.createFriendRequest({ id: nanoid(), from_user_id: req.user.id, to_user_id: to.id });
  ok(res, {});
});

app.post("/api/friend-requests/action", requireUser(db), (req, res) => {
  const parsed = FriendReqActionSchema.safeParse(req.body);
  if (!parsed.success) return bad(res, 400, zodErrorToMessage(parsed.error));
  const fr = db.getFriendRequest(parsed.data.requestId);
  if (!fr) return bad(res, 404, "Request not found");
  if (fr.status !== "pending") return bad(res, 409, "Request not pending");

  const isSender = fr.from_user_id === req.user.id;
  const isReceiver = fr.to_user_id === req.user.id;
  if (!isSender && !isReceiver) return bad(res, 403, "Not allowed");

  if (parsed.data.action === "cancel") {
    if (!isSender) return bad(res, 403, "Only sender can cancel");
    db.updateFriendRequestStatus(fr.id, "cancelled");
    return ok(res, {});
  }
  if (parsed.data.action === "decline") {
    if (!isReceiver) return bad(res, 403, "Only receiver can decline");
    db.updateFriendRequestStatus(fr.id, "declined");
    return ok(res, {});
  }
  if (parsed.data.action === "accept") {
    if (!isReceiver) return bad(res, 403, "Only receiver can accept");
    db.acceptFriendRequest(fr.id);
    return ok(res, {});
  }
});

app.post("/api/block", requireUser(db), (req, res) => {
  const parsed = BlockSchema.safeParse(req.body);
  if (!parsed.success) return bad(res, 400, zodErrorToMessage(parsed.error));
  const other = db.getUserByUsername(parsed.data.username);
  if (!other) return bad(res, 404, "User not found");
  if (other.id === req.user.id) return bad(res, 400, "Cannot block yourself");
  db.setBlock(req.user.id, other.id, parsed.data.blocked);
  ok(res, {});
});

app.post("/api/keys/identity", requireUser(db), (req, res) => {
  const parsed = UpdateIdentitySchema.safeParse(req.body);
  if (!parsed.success) return bad(res, 400, zodErrorToMessage(parsed.error));

  const user = db.getUserById(req.user.id);
  const totpEnc = safeJsonParse(user.totp_secret_enc_json);
  if (!totpEnc) return bad(res, 500, "Server OTP config error");
  const totpSecret = decryptServerSecret(totpEnc);
  const okOtp = authenticator.check(parsed.data.otp, totpSecret);
  if (!okOtp) return bad(res, 401, "Invalid OTP");

  db.updateIdentityPk(req.user.id, parsed.data.identityPkB64);
  ok(res, {});
});

const httpsServer = https.createServer(tls, app);

const io = new SocketIOServer(httpsServer, {
  cors: {
    origin: CONFIG.allowedOrigins,
    credentials: true
  },
  maxHttpBufferSize: CONFIG.maxMsgBytes
});

function socketAuthToken(socket) {
  const t = socket.handshake.auth?.token || socket.handshake.query?.token;
  return typeof t === "string" ? t : null;
}

function socketRequireSession(socket) {
  const token = socketAuthToken(socket);
  if (!token) return null;
  const session = db.getSession(token);
  if (!session) return null;
  if (session.expires_at_ms <= db.nowMs()) {
    db.deleteSession(token);
    return null;
  }
  const user = db.getUserById(session.user_id);
  if (!user) return null;
  return { token, user };
}

const onlineByUserId = new Map(); // userId -> Set(socketId)

function addOnline(userId, socketId) {
  if (!onlineByUserId.has(userId)) onlineByUserId.set(userId, new Set());
  onlineByUserId.get(userId).add(socketId);
}

function removeOnline(userId, socketId) {
  const set = onlineByUserId.get(userId);
  if (!set) return;
  set.delete(socketId);
  if (set.size === 0) onlineByUserId.delete(userId);
}

function emitToUser(userId, event, payload) {
  const socketIds = onlineByUserId.get(userId);
  if (!socketIds) return false;
  for (const sid of socketIds) io.to(sid).emit(event, payload);
  return true;
}

io.on("connection", (socket) => {
  const sess = socketRequireSession(socket);
  if (!sess) {
    socket.emit("error", { error: "unauthorized" });
    socket.disconnect(true);
    return;
  }

  const user = sess.user;
  addOnline(user.id, socket.id);

  // Flush queued ciphertext (store-and-forward).
  const queued = db.listQueuedMessages(user.id, 200);
  for (const q of queued) {
    const header = safeJsonParse(q.header_json);
    const body = safeJsonParse(q.body_json);
    if (!header || !body) {
      db.deleteQueuedMessage(q.id);
      continue;
    }
    socket.emit("incoming_ciphertext", { header, body, queued: true });
    db.deleteQueuedMessage(q.id); // best-effort (duplicates are handled client-side)
  }

  socket.on("send_ciphertext", (data, cb) => {
    const parsed = SendCiphertextSchema.safeParse(data);
    if (!parsed.success) {
      cb?.({ ok: false, error: zodErrorToMessage(parsed.error) });
      return;
    }

    const { toUsername, header, body } = parsed.data;
    if (header.from !== user.username) {
      cb?.({ ok: false, error: "Header sender mismatch" });
      return;
    }
    if (header.to !== toUsername) {
      cb?.({ ok: false, error: "Header receiver mismatch" });
      return;
    }

    const toUser = db.getUserByUsername(toUsername);
    if (!toUser) {
      cb?.({ ok: false, error: "User not found" });
      return;
    }
    if (!db.areFriends(user.id, toUser.id)) {
      cb?.({ ok: false, error: "Not friends" });
      return;
    }
    if (db.isBlocked(toUser.id, user.id) || db.isBlocked(user.id, toUser.id)) {
      cb?.({ ok: false, error: "Blocked" });
      return;
    }

    const expiresAtMs = clampExpiry(db, header.expiresAtMs);
    const payload = { header: { ...header, expiresAtMs }, body };

    const deliveredToSocket = emitToUser(toUser.id, "incoming_ciphertext", payload);
    if (!deliveredToSocket) {
      db.enqueueMessage({
        id: nanoid(),
        to_user_id: toUser.id,
        from_user_id: user.id,
        header_json: JSON.stringify(payload.header),
        body_json: JSON.stringify(payload.body),
        expires_at_ms: expiresAtMs
      });
    }

    cb?.({ ok: true, status: "SENT" });
  });

  socket.on("disconnect", () => {
    removeOnline(user.id, socket.id);
  });
});

if (process.argv.includes("--with-client")) {
  const clientDist = path.join(process.cwd(), "..", "client", "dist");
  if (fs.existsSync(clientDist)) {
    app.use(express.static(clientDist));
    app.get("*", (req, res) => res.sendFile(path.join(clientDist, "index.html")));
  }
}

httpsServer.listen(CONFIG.port, () => {
  // No sensitive logging. Show only bind info.
  console.log(`Secure IM server listening on ${CONFIG.publicOrigin}`);
});


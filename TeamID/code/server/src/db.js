import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import initSqlJs from "sql.js";
import { CONFIG } from "./config.js";

let SQL = null;
let db = null;
let saveScheduled = false;

function ensureDir(p) {
  fs.mkdirSync(p, { recursive: true });
}

function nowMs() {
  return Date.now();
}

function execAll(sql, params = {}) {
  db.exec(sql, params);
}

function getOne(sql, params = {}) {
  const stmt = db.prepare(sql);
  try {
    stmt.bind(params);
    if (!stmt.step()) return null;
    return stmt.getAsObject();
  } finally {
    stmt.free();
  }
}

function getMany(sql, params = {}) {
  const stmt = db.prepare(sql);
  const out = [];
  try {
    stmt.bind(params);
    while (stmt.step()) out.push(stmt.getAsObject());
    return out;
  } finally {
    stmt.free();
  }
}

function run(sql, params = {}) {
  const stmt = db.prepare(sql);
  try {
    stmt.bind(params);
    stmt.step();
  } finally {
    stmt.free();
  }
}

function scheduleSave() {
  if (saveScheduled) return;
  saveScheduled = true;
  setTimeout(() => {
    saveScheduled = false;
    saveDb();
  }, 250);
}

function saveDb() {
  ensureDir(path.dirname(CONFIG.dbPath));
  const data = db.export();
  fs.writeFileSync(CONFIG.dbPath, Buffer.from(data));
}

export async function initDb() {
  ensureDir(CONFIG.dataDir);
  const __dirname = path.dirname(fileURLToPath(import.meta.url));
  SQL = await initSqlJs({
    locateFile: (file) => path.join(__dirname, "..", "node_modules", "sql.js", "dist", file)
  });

  const dbExists = fs.existsSync(CONFIG.dbPath);
  if (dbExists) {
    const file = fs.readFileSync(CONFIG.dbPath);
    db = new SQL.Database(new Uint8Array(file));
  } else {
    db = new SQL.Database();
  }

  execAll(`
    PRAGMA journal_mode = MEMORY;
    PRAGMA foreign_keys = ON;

    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      username TEXT UNIQUE NOT NULL,
      pw_salt_b64 TEXT NOT NULL,
      pw_hash_b64 TEXT NOT NULL,
      totp_secret_enc_json TEXT NOT NULL,
      identity_pk_b64 TEXT NOT NULL,
      created_at_ms INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS sessions (
      token TEXT PRIMARY KEY,
      user_id TEXT NOT NULL,
      expires_at_ms INTEGER NOT NULL,
      created_at_ms INTEGER NOT NULL,
      FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS friend_requests (
      id TEXT PRIMARY KEY,
      from_user_id TEXT NOT NULL,
      to_user_id TEXT NOT NULL,
      status TEXT NOT NULL, -- pending|accepted|declined|cancelled
      created_at_ms INTEGER NOT NULL,
      updated_at_ms INTEGER NOT NULL,
      UNIQUE(from_user_id, to_user_id),
      FOREIGN KEY(from_user_id) REFERENCES users(id) ON DELETE CASCADE,
      FOREIGN KEY(to_user_id) REFERENCES users(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS friends (
      user_id TEXT NOT NULL,
      friend_user_id TEXT NOT NULL,
      created_at_ms INTEGER NOT NULL,
      PRIMARY KEY (user_id, friend_user_id),
      FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE,
      FOREIGN KEY(friend_user_id) REFERENCES users(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS blocks (
      user_id TEXT NOT NULL,
      blocked_user_id TEXT NOT NULL,
      created_at_ms INTEGER NOT NULL,
      PRIMARY KEY (user_id, blocked_user_id),
      FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE,
      FOREIGN KEY(blocked_user_id) REFERENCES users(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS queued_messages (
      id TEXT PRIMARY KEY,
      to_user_id TEXT NOT NULL,
      from_user_id TEXT NOT NULL,
      header_json TEXT NOT NULL,
      body_json TEXT NOT NULL,
      expires_at_ms INTEGER NOT NULL,
      created_at_ms INTEGER NOT NULL,
      FOREIGN KEY(to_user_id) REFERENCES users(id) ON DELETE CASCADE,
      FOREIGN KEY(from_user_id) REFERENCES users(id) ON DELETE CASCADE
    );
  `);

  if (!dbExists) saveDb();

  setInterval(() => {
    pruneExpired();
  }, 10_000).unref?.();

  return api;
}

function pruneExpired() {
  const now = nowMs();
  run(
    `DELETE FROM sessions WHERE expires_at_ms <= :now`,
    { ":now": now }
  );
  run(
    `DELETE FROM queued_messages WHERE expires_at_ms <= :now`,
    { ":now": now }
  );
  scheduleSave();
}

const api = {
  nowMs,
  saveDb,

  getUserByUsername(username) {
    return getOne(
      `SELECT * FROM users WHERE username = :u`,
      { ":u": username }
    );
  },
  getUserById(id) {
    return getOne(`SELECT * FROM users WHERE id = :id`, { ":id": id });
  },
  listUsersByPrefix(prefix, limit = 10) {
    return getMany(
      `SELECT id, username, identity_pk_b64, created_at_ms FROM users
       WHERE username LIKE :p
       ORDER BY username ASC
       LIMIT :lim`,
      { ":p": `${prefix}%`, ":lim": limit }
    );
  },
  createUser({ id, username, pw_salt_b64, pw_hash_b64, totp_secret_enc_json, identity_pk_b64 }) {
    run(
      `INSERT INTO users(id, username, pw_salt_b64, pw_hash_b64, totp_secret_enc_json, identity_pk_b64, created_at_ms)
       VALUES(:id,:u,:s,:h,:t,:pk,:c)`,
      {
        ":id": id,
        ":u": username,
        ":s": pw_salt_b64,
        ":h": pw_hash_b64,
        ":t": totp_secret_enc_json,
        ":pk": identity_pk_b64,
        ":c": nowMs()
      }
    );
    scheduleSave();
  },
  updateIdentityPk(userId, identityPkB64) {
    run(
      `UPDATE users SET identity_pk_b64 = :pk WHERE id = :id`,
      { ":pk": identityPkB64, ":id": userId }
    );
    scheduleSave();
  },

  createSession({ token, user_id, expires_at_ms }) {
    run(
      `INSERT INTO sessions(token, user_id, expires_at_ms, created_at_ms)
       VALUES(:t,:u,:e,:c)`,
      { ":t": token, ":u": user_id, ":e": expires_at_ms, ":c": nowMs() }
    );
    scheduleSave();
  },
  getSession(token) {
    return getOne(
      `SELECT * FROM sessions WHERE token = :t`,
      { ":t": token }
    );
  },
  deleteSession(token) {
    run(`DELETE FROM sessions WHERE token = :t`, { ":t": token });
    scheduleSave();
  },
  deleteAllSessionsForUser(userId) {
    run(`DELETE FROM sessions WHERE user_id = :u`, { ":u": userId });
    scheduleSave();
  },

  isBlocked(aUserId, bUserId) {
    const row = getOne(
      `SELECT 1 AS ok FROM blocks WHERE user_id = :a AND blocked_user_id = :b`,
      { ":a": aUserId, ":b": bUserId }
    );
    return !!row;
  },
  setBlock(userId, blockedUserId, blocked) {
    if (blocked) {
      run(
        `INSERT OR IGNORE INTO blocks(user_id, blocked_user_id, created_at_ms)
         VALUES(:u,:b,:c)`,
        { ":u": userId, ":b": blockedUserId, ":c": nowMs() }
      );
      run(
        `DELETE FROM friends WHERE (user_id = :u AND friend_user_id = :b) OR (user_id = :b AND friend_user_id = :u)`,
        { ":u": userId, ":b": blockedUserId }
      );
    } else {
      run(
        `DELETE FROM blocks WHERE user_id = :u AND blocked_user_id = :b`,
        { ":u": userId, ":b": blockedUserId }
      );
    }
    scheduleSave();
  },

  areFriends(aUserId, bUserId) {
    const row = getOne(
      `SELECT 1 AS ok FROM friends WHERE user_id = :a AND friend_user_id = :b`,
      { ":a": aUserId, ":b": bUserId }
    );
    return !!row;
  },
  listFriends(userId) {
    return getMany(
      `SELECT u.id, u.username, u.identity_pk_b64, f.created_at_ms
       FROM friends f
       JOIN users u ON u.id = f.friend_user_id
       WHERE f.user_id = :u
       ORDER BY u.username ASC`,
      { ":u": userId }
    );
  },
  removeFriend(userId, friendUserId) {
    run(
      `DELETE FROM friends WHERE (user_id = :u AND friend_user_id = :f) OR (user_id = :f AND friend_user_id = :u)`,
      { ":u": userId, ":f": friendUserId }
    );
    scheduleSave();
  },

  createFriendRequest({ id, from_user_id, to_user_id }) {
    run(
      `INSERT INTO friend_requests(id, from_user_id, to_user_id, status, created_at_ms, updated_at_ms)
       VALUES(:id,:f,:t,'pending',:c,:c)`,
      { ":id": id, ":f": from_user_id, ":t": to_user_id, ":c": nowMs() }
    );
    scheduleSave();
  },
  getFriendRequest(id) {
    return getOne(`SELECT * FROM friend_requests WHERE id = :id`, { ":id": id });
  },
  getPendingFriendRequest(fromUserId, toUserId) {
    return getOne(
      `SELECT * FROM friend_requests WHERE from_user_id = :f AND to_user_id = :t AND status='pending'`,
      { ":f": fromUserId, ":t": toUserId }
    );
  },
  listFriendRequestsForUser(userId) {
    return getMany(
      `SELECT fr.*, uf.username AS from_username, ut.username AS to_username
       FROM friend_requests fr
       JOIN users uf ON uf.id = fr.from_user_id
       JOIN users ut ON ut.id = fr.to_user_id
       WHERE fr.from_user_id = :u OR fr.to_user_id = :u
       ORDER BY fr.updated_at_ms DESC`,
      { ":u": userId }
    );
  },
  updateFriendRequestStatus(id, status) {
    run(
      `UPDATE friend_requests SET status=:s, updated_at_ms=:u WHERE id=:id`,
      { ":s": status, ":u": nowMs(), ":id": id }
    );
    scheduleSave();
  },
  acceptFriendRequest(id) {
    const fr = api.getFriendRequest(id);
    if (!fr || fr.status !== "pending") return false;
    api.updateFriendRequestStatus(id, "accepted");
    run(
      `INSERT OR IGNORE INTO friends(user_id, friend_user_id, created_at_ms)
       VALUES(:a,:b,:c),(:b,:a,:c)`,
      { ":a": fr.from_user_id, ":b": fr.to_user_id, ":c": nowMs() }
    );
    scheduleSave();
    return true;
  },

  enqueueMessage({ id, to_user_id, from_user_id, header_json, body_json, expires_at_ms }) {
    run(
      `INSERT INTO queued_messages(id, to_user_id, from_user_id, header_json, body_json, expires_at_ms, created_at_ms)
       VALUES(:id,:t,:f,:h,:b,:e,:c)`,
      {
        ":id": id,
        ":t": to_user_id,
        ":f": from_user_id,
        ":h": header_json,
        ":b": body_json,
        ":e": expires_at_ms,
        ":c": nowMs()
      }
    );
    scheduleSave();
  },
  listQueuedMessages(toUserId, limit = 200) {
    return getMany(
      `SELECT * FROM queued_messages
       WHERE to_user_id = :t
       ORDER BY created_at_ms ASC
       LIMIT :lim`,
      { ":t": toUserId, ":lim": limit }
    );
  },
  deleteQueuedMessage(id) {
    run(`DELETE FROM queued_messages WHERE id = :id`, { ":id": id });
    scheduleSave();
  }
};


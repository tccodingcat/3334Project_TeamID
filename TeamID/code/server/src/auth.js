import { randomToken } from "./crypto.js";
import { CONFIG } from "./config.js";

export function parseBearer(req) {
  const h = req.headers.authorization || "";
  const m = /^Bearer\s+(.+)$/.exec(h);
  return m?.[1] || null;
}

export function requireUser(db) {
  return (req, res, next) => {
    const token = parseBearer(req) || req.cookies?.session || null;
    if (!token) return res.status(401).json({ error: "Not authenticated" });
    const session = db.getSession(token);
    if (!session) return res.status(401).json({ error: "Invalid session" });
    if (session.expires_at_ms <= db.nowMs()) {
      db.deleteSession(token);
      return res.status(401).json({ error: "Session expired" });
    }
    const user = db.getUserById(session.user_id);
    if (!user) return res.status(401).json({ error: "Invalid session" });
    req.user = { id: user.id, username: user.username };
    req.sessionToken = token;
    next();
  };
}

export function createSession(db, userId) {
  const token = randomToken(32);
  const expires_at_ms = db.nowMs() + CONFIG.sessionTtlMs;
  db.createSession({ token, user_id: userId, expires_at_ms });
  return { token, expires_at_ms };
}


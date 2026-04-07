import path from "node:path";

export const ROOT_DIR = path.resolve(process.cwd());

export const CONFIG = {
  port: Number(process.env.PORT || 8443),
  publicOrigin: process.env.PUBLIC_ORIGIN || "https://localhost:8443",
  allowedOrigins:
    (process.env.ALLOWED_ORIGINS ||
      "https://localhost:8443,https://localhost:5173,http://localhost:5173")
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean),
  serverSecret:
    process.env.SERVER_SECRET ||
    "dev-insecure-secret-change-me-in-env-32+chars",
  dataDir: process.env.DATA_DIR || path.join(ROOT_DIR, "data"),
  tlsDir: process.env.TLS_DIR || path.join(ROOT_DIR, "tls"),
  dbPath: process.env.DB_PATH || path.join(ROOT_DIR, "data", "db.sqlite"),
  sessionTtlMs: Number(process.env.SESSION_TTL_MS || 60 * 60 * 1000),
  maxMsgBytes: Number(process.env.MAX_MSG_BYTES || 128 * 1024),
  queuedRetentionMs: Number(
    process.env.QUEUED_RETENTION_MS || 7 * 24 * 60 * 60 * 1000
  )
};


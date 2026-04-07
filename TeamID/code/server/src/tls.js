import fs from "node:fs";
import path from "node:path";
import selfsigned from "selfsigned";
import { CONFIG } from "./config.js";

function ensureDir(p) {
  fs.mkdirSync(p, { recursive: true });
}

export function loadOrCreateTlsCert() {
  ensureDir(CONFIG.tlsDir);

  const keyPath = path.join(CONFIG.tlsDir, "localhost.key.pem");
  const certPath = path.join(CONFIG.tlsDir, "localhost.cert.pem");

  if (fs.existsSync(keyPath) && fs.existsSync(certPath)) {
    return {
      key: fs.readFileSync(keyPath),
      cert: fs.readFileSync(certPath)
    };
  }

  const attrs = [{ name: "commonName", value: "localhost" }];
  const pems = selfsigned.generate(attrs, {
    days: 3650,
    algorithm: "sha256",
    keySize: 2048,
    extensions: [
      { name: "basicConstraints", cA: false },
      {
        name: "subjectAltName",
        altNames: [{ type: 2, value: "localhost" }]
      }
    ]
  });

  fs.writeFileSync(keyPath, pems.private, { encoding: "utf8" });
  fs.writeFileSync(certPath, pems.cert, { encoding: "utf8" });

  return { key: pems.private, cert: pems.cert };
}


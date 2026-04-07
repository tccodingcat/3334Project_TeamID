# COMP3334 Secure IM — Run & Deployment Guide

This guide walks you through running the Secure IM system on **Windows 11** (or Windows 10) from a clean machine. The server and client must both be started; the client talks to the server over HTTPS and WebSocket.

---

## 1. Prerequisites

- **Node.js LTS** (includes npm)  
  - Download: https://nodejs.org (choose LTS, 64-bit Windows).  
  - Install with default options.  
  - Confirm in PowerShell: `node -v` and `npm -v` should show versions.

- **Browser**  
  - Any modern browser (Chrome, Edge, Firefox). You will need to accept the self-signed TLS certificate once for `https://localhost:8443` and `https://localhost:5173`.

No separate database server is required; the app uses embedded SQLite (via `sql.js`).

---

## 2. Project layout (TeamID)

```
TeamID/
  code/           ← this folder
    package.json
    RUN_GUIDE.md  ← this file
    server/
      src/
      db/
        schema.sql   ← DB import file for submission
      package.json
    client/
      src/
      package.json
  report.pdf      ← your report
  video.mp4       ← your presentation video
```

---

## 3. One-time setup: install dependencies

From a **PowerShell** (or Command Prompt) window:

1. Go to the project root:
   ```powershell
   cd path\to\TeamID\code
   ```
   Replace `path\to\TeamID` with your actual path (e.g. `G:\sem2\3334\TeamID`).

2. Install dependencies for **server** and **client** (recommended on Windows — avoids workspace symlink issues):
   ```powershell
   cd server
   npm install
   cd ..\client
   npm install
   cd ..
   ```
   Alternatively, from `TeamID\code` you can run `npm run install:all`; if you see an error about symlinks or EISDIR, use the manual steps above instead.

Wait until both finish without errors.

---

## 4. Start the server

1. Open a **PowerShell** window.
2. Go to the server folder and start the server:
   ```powershell
   cd path\to\TeamID\code\server
   node src/index.js
   ```

3. On **first run**, the server will:
   - Create a **self-signed TLS certificate** in `server/tls/` (e.g. `localhost.key.pem`, `localhost.cert.pem`).
   - Create the SQLite database file at `server/data/db.sqlite` and the required tables.

4. You should see:
   ```
   Secure IM server listening on https://localhost:8443
   ```

5. Leave this window open. The server must stay running while you use the app.

6. If your browser later opens `https://localhost:8443` directly, accept the certificate warning once (e.g. “Advanced” → “Proceed to localhost”).

---

## 5. Start the client (dev mode)

1. Open a **second** PowerShell window.
2. Start the client:
   ```powershell
   cd path\to\TeamID\code\client
   npm run dev
   ```

3. Vite will start and show something like:
   ```
   VITE v5.x.x  ready in xxx ms
   ➜  Local:   https://localhost:5173/
   ```

4. Open your browser and go to: **https://localhost:5173**

5. If the browser shows a certificate warning for `localhost:5173`, accept it once (e.g. “Advanced” → “Proceed”).

You should see the **COMP3334 Secure IM** login/register screen.

---

## 6. Using the app (short version)

- **Register**: Choose “Register”, enter username (e.g. `alice`) and password (min 10 characters). After registration, the app shows an **OTP secret** once — add it to an authenticator app (e.g. Google Authenticator) so you can generate 6-digit OTP codes.
- **Login**: Enter username, password, and the current 6-digit OTP from your authenticator.
- **Add friend**: After login, click “+ Add” in the Contacts panel, enter the other user’s username (e.g. `bob`). The other user must **Accept** the request in their “Pending friend requests” section.
- **Chat**: Click a contact to open the conversation. Type a message, optionally choose a self-destruct TTL (e.g. 30 seconds), and click Send. Status will show **Sent** then **Delivered** when the recipient’s client has received and acknowledged the message.
- **Identity fingerprint**: Shown in the UI; compare it out-of-band with your contact to verify keys. If a contact’s key changes, the app will show “Warning: identity key changed”.

---

## 7. Database import file (for submission)

Your project requires “a file that can be imported to database”. Use:

- **`TeamID/code/server/db/schema.sql`**

It defines all tables: `users`, `sessions`, `friend_requests`, `friends`, `blocks`, `queued_messages`. The live app uses the same schema to create `server/data/db.sqlite` on first run.

---

## 8. Troubleshooting

| Problem | What to do |
|--------|------------|
| `Cannot find package 'cors'` / `socket.io` (or similar) | Dependencies not installed or in wrong place. From `TeamID\code`: run `npm run install:all`, **or** open `server` and run `npm install`, then open `client` and run `npm install`. If you still see the error, delete `server\node_modules` and `client\node_modules`, then run `npm install` again inside each folder. |
| Server won’t start / port in use | Ensure no other process is using port 8443. Close any other instance of the server. |
| Client can’t reach server | Ensure the server is running and you opened **https://localhost:5173** (not http). Accept the self-signed cert for both 8443 and 5173 if prompted. |
| OTP “Invalid OTP” | Use the current 6-digit code from your authenticator; codes rotate every 30 seconds. Ensure the secret was added correctly at registration. |

---

## 9. Summary

1. Install Node.js from https://nodejs.org  
2. In `TeamID/code`: run `npm run install:all`  
3. In `TeamID/code/server`: run `node src/index.js` (leave it running)  
4. In `TeamID/code/client`: run `npm run dev`  
5. Open **https://localhost:5173** in your browser and accept the certificate if asked  
6. Register, add OTP to authenticator, login, add friends, and chat  

The system is designed to run locally with the above steps. If you hit an error, check the troubleshooting section and ensure both server and client are started and dependencies are installed.

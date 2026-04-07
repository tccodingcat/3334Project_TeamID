import React, { useEffect, useMemo, useRef, useState } from "react";

import { ApiClient } from "../util/api.js";
import { E2EEEngine } from "../util/e2ee.js";
import { createSocket } from "../util/realtime.js";

const TTL_OPTIONS = [
  { label: "No expiry", value: 0 },
  { label: "30 seconds", value: 30_000 },
  { label: "10 minutes", value: 10 * 60_000 }
];

export function App() {
  const api = useMemo(() => new ApiClient(), []);
  const [health, setHealth] = useState(null);
  const [error, setError] = useState("");

  const [e2ee, setE2ee] = useState(null);
  const [identityFp, setIdentityFp] = useState("");

  const [me, setMe] = useState(null);
  const [authView, setAuthView] = useState("login"); // 'login' | 'register'
  const [authForm, setAuthForm] = useState({ username: "", password: "", otp: "" });
  const [registerOtpInfo, setRegisterOtpInfo] = useState(null);

  const [friends, setFriends] = useState([]);
  const friendsRef = useRef([]);
  friendsRef.current = friends;
  const [friendRequests, setFriendRequests] = useState([]);
  const [socket, setSocket] = useState(null);

  const [selectedFriend, setSelectedFriend] = useState(null);
  const [messagesByConv, setMessagesByConv] = useState({}); // convId -> [{...}]
  const [chatInput, setChatInput] = useState("");
  const [ttlMs, setTtlMs] = useState(0);

  useEffect(() => {
    api
      .health()
      .then((h) => setHealth(h))
      .catch((e) => setError(String(e?.message || e)));
  }, [api]);

  useEffect(() => {
    const engine = new E2EEEngine({
      usernameGetter: () => me?.username || ""
    });
    engine
      .init()
      .then(() => {
        setE2ee(engine);
        setIdentityFp(engine.getIdentityFingerprint());
      })
      .catch((e) => console.error("E2EE init failed", e));
  }, [me?.username]);

  useEffect(() => {
    if (!me || !api.token || !e2ee) return;
    const s = createSocket({
      baseUrl: api.baseUrl,
      token: api.token,
      onIncoming: (payload) => {
        handleIncomingCiphertext(payload);
      }
    });
    setSocket(s);
    return () => {
      s.disconnect();
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [me, api.token, e2ee]);

  function convIdForUser(username) {
    if (!me) return null;
    return e2ee.conversationIdFor(me.username, username);
  }

  function pushMessageToState(convId, msg) {
    setMessagesByConv((prev) => {
      const existing = prev[convId] || [];
      const all = [...existing, msg];
      // basic paging: keep last 100
      return { ...prev, [convId]: all.slice(-100) };
    });
  }

  function loadInitialData() {
    if (!api.token) return;
    api
      .me()
      .then((res) => setMe(res.me))
      .catch(() => {});
    api
      .listFriends()
      .then((res) => setFriends(res.friends || []))
      .catch(() => {});
    api
      .listFriendRequests()
      .then((res) => setFriendRequests(res.requests || []))
      .catch(() => {});
  }

  function handleAuthChange(field, value) {
    setAuthForm((f) => ({ ...f, [field]: value }));
  }

  async function handleRegister(e) {
    e.preventDefault();
    if (!e2ee) return;
    try {
      const identityPkB64 = e2ee.getIdentityPublicKeyB64();
      const res = await api.register({
        username: authForm.username,
        password: authForm.password,
        identityPkB64
      });
      setRegisterOtpInfo({
        otpauth: res.otpauth,
        totpSecret: res.totpSecret
      });
    } catch (err) {
      alert(err.message || String(err));
    }
  }

  async function handleLogin(e) {
    e.preventDefault();
    try {
      const res = await api.login({
        username: authForm.username,
        password: authForm.password,
        otp: authForm.otp
      });
      api.setToken(res.token);
      setMe(res.me);
      loadInitialData();
      setRegisterOtpInfo(null);
    } catch (err) {
      alert(err.message || String(err));
    }
  }

  async function handleLogout() {
    try {
      await api.logout();
    } catch {
      // ignore
    }
    api.setToken("");
    setMe(null);
    setFriends([]);
    setFriendRequests([]);
    setMessagesByConv({});
    setSelectedFriend(null);
  }

  async function handleSendFriendRequest() {
    const target = window.prompt("Enter username to add as friend:");
    if (!target) return;
    try {
      await api.sendFriendRequest(target);
      const res = await api.listFriendRequests();
      setFriendRequests(res.requests || []);
      alert("Friend request sent.");
    } catch (err) {
      alert(err.message || String(err));
    }
  }

  async function handleFriendRequestAction(id, action) {
    try {
      await api.actOnFriendRequest({ requestId: id, action });
      const [frRes, friendsRes] = await Promise.all([
        api.listFriendRequests(),
        api.listFriends()
      ]);
      setFriendRequests(frRes.requests || []);
      setFriends(friendsRes.friends || []);
    } catch (err) {
      alert(err.message || String(err));
    }
  }

  function currentMessages() {
    if (!me || !selectedFriend) return [];
    const convId = convIdForUser(selectedFriend.username);
    return messagesByConv[convId] || [];
  }

  function markConversationSeen(friendUsername) {
    if (!me || !friendUsername) return;
    const convId = convIdForUser(friendUsername);
    setMessagesByConv((prev) => {
      const list = prev[convId];
      if (!list || list.length === 0) return prev;
      const updated = list.map((m) =>
        !m.isMine ? { ...m, seen: true } : m
      );
      return { ...prev, [convId]: updated };
    });
  }

  async function handleSendMessage(e) {
    e.preventDefault();
    if (!socket || !e2ee || !me || !selectedFriend) return;
    const text = chatInput.trim();
    if (!text) return;
    const ttl = Number(ttlMs) || 0;

    try {
      const { header, body } = e2ee.encryptFor({
        toUsername: selectedFriend.username,
        toIdentityPkB64: selectedFriend.identityPkB64,
        type: "MSG",
        logicalContent: { kind: "text", text },
        ttlMs: ttl || undefined
      });

      const convId = header.convId;
      const localMsg = {
        id: header.msgId,
        from: me.username,
        to: selectedFriend.username,
        text,
        sentAtMs: header.sentAtMs,
        expiresAtMs: header.expiresAtMs,
        status: "SENT",
        isMine: true
      };
      pushMessageToState(convId, localMsg);
      setChatInput("");

      socket.emit(
        "send_ciphertext",
        { toUsername: selectedFriend.username, header, body },
        (ack) => {
          if (!ack?.ok) {
            alert(ack?.error || "Send failed");
          }
        }
      );
    } catch (err) {
      alert(err.message || String(err));
    }
  }

  function markDelivered(convId, msgId) {
    setMessagesByConv((prev) => {
      const msgs = prev[convId];
      if (!msgs) return prev;
      const updated = msgs.map((m) =>
        m.id === msgId ? { ...m, status: "DELIVERED" } : m
      );
      return { ...prev, [convId]: updated };
    });
  }

  function handleIncomingCiphertext({ header, body }) {
    if (!e2ee || !me) return;

    const from = header.from;
    const to = header.to;
    const convId = header.convId;

    const friendsList = friendsRef.current;
    const peer =
      friendsList.find((f) => f.username === from) ||
      (from === me.username
        ? friendsList.find((f) => f.username === to)
        : null);
    if (!peer) return;

    const peerInfo = e2ee.notePeerIdentity(peer.username, peer.identityPkB64);

    const result = e2ee.decryptIncoming({
      header,
      body,
      fromIdentityPkB64: peer.identityPkB64
    });
    if (!result) return;

    const now = Date.now();
    if (header.expiresAtMs && header.expiresAtMs <= now) {
      return;
    }

    if (header.type === "ACK") {
      const ackFor = result.plaintext?.content?.ackFor;
      if (ackFor) {
        markDelivered(convId, ackFor);
      }
      return;
    }

    const logical = result.plaintext?.content;
    if (logical?.kind === "text") {
      const msg = {
        id: header.msgId,
        from,
        to,
        text: logical.text,
        sentAtMs: header.sentAtMs,
        expiresAtMs: header.expiresAtMs,
        status: "DELIVERED",
        isMine: from === me.username,
        seen: selectedFriend?.username === from,
        peerFingerprintChanged: peerInfo.changed
      };
      pushMessageToState(convId, msg);

      if (from !== me.username) {
        const { header: ackHeader, body: ackBody } = e2ee.encryptFor({
          toUsername: from,
          toIdentityPkB64: peer.identityPkB64,
          type: "ACK",
          logicalContent: { ackFor: header.msgId }
        });
        socket?.emit("send_ciphertext", {
          toUsername: from,
          header: ackHeader,
          body: ackBody
        });
      }

      if (header.expiresAtMs) {
        const delay = header.expiresAtMs - now;
        if (delay > 0 && delay < 7 * 24 * 60 * 60 * 1000) {
          setTimeout(() => {
            setMessagesByConv((prev) => {
              const list = prev[convId] || [];
              const filtered = list.filter((m) => m.id !== header.msgId);
              return { ...prev, [convId]: filtered };
            });
          }, delay);
        }
      }
    }
  }

  function renderAuth() {
    return (
      <div
        style={{
          display: "flex",
          gap: 24,
          alignItems: "flex-start"
        }}
      >
        <form
          onSubmit={authView === "login" ? handleLogin : handleRegister}
          style={{
            padding: 16,
            border: "1px solid #ccc",
            borderRadius: 8,
            minWidth: 320
          }}
        >
          <div style={{ marginBottom: 12 }}>
            <strong>
              {authView === "login"
                ? "Login (password + OTP)"
                : "Register new account"}
            </strong>
          </div>
          <div style={{ marginBottom: 8 }}>
            <label>
              <div>Username</div>
              <input
                required
                value={authForm.username}
                onChange={(e) => handleAuthChange("username", e.target.value)}
                style={{ width: "100%" }}
              />
            </label>
          </div>
          <div style={{ marginBottom: 8 }}>
            <label>
              <div>Password</div>
              <input
                required
                type="password"
                value={authForm.password}
                onChange={(e) => handleAuthChange("password", e.target.value)}
                style={{ width: "100%" }}
              />
            </label>
          </div>
          {authView === "login" && (
            <div style={{ marginBottom: 8 }}>
              <label>
                <div>OTP (6 digits)</div>
                <input
                  required
                  value={authForm.otp}
                  onChange={(e) => handleAuthChange("otp", e.target.value)}
                  style={{ width: "100%" }}
                />
              </label>
            </div>
          )}
          <button type="submit" style={{ marginTop: 8 }}>
            {authView === "login" ? "Login" : "Register"}
          </button>

          <div style={{ marginTop: 12, fontSize: 13 }}>
            {authView === "login" ? (
              <button
                type="button"
                onClick={() => setAuthView("register")}
                style={{ padding: 0, border: "none", background: "none", color: "#06c", cursor: "pointer" }}
              >
                Need an account? Register
              </button>
            ) : (
              <button
                type="button"
                onClick={() => setAuthView("login")}
                style={{ padding: 0, border: "none", background: "none", color: "#06c", cursor: "pointer" }}
              >
                Already registered? Login
              </button>
            )}
          </div>
        </form>

        <div style={{ flex: 1, maxWidth: 400 }}>
          <div
            style={{
              padding: 12,
              border: "1px solid #ddd",
              borderRadius: 8,
              marginBottom: 12
            }}
          >
            <div style={{ fontWeight: 600, marginBottom: 4 }}>
              Identity key fingerprint
            </div>
            {e2ee ? (
              <code style={{ fontSize: 13, wordBreak: "break-all" }}>
                {identityFp || "(generating…)"}
              </code>
            ) : (
              <div>Initializing E2EE…</div>
            )}
            <div style={{ fontSize: 12, marginTop: 4, color: "#555" }}>
              Compare this fingerprint with your contact out-of-band to verify
              identity keys.
            </div>
          </div>
          {registerOtpInfo && (
            <div
              style={{
                padding: 12,
                border: "1px solid #f0b429",
                borderRadius: 8,
                background: "#fff8e1"
              }}
            >
              <div style={{ fontWeight: 600, marginBottom: 4 }}>
                OTP enrollment (shown once)
              </div>
              <div style={{ fontSize: 13, marginBottom: 4 }}>
                Secret (for authenticator app):
              </div>
              <code style={{ fontSize: 13, wordBreak: "break-all" }}>
                {registerOtpInfo.totpSecret}
              </code>
              <div style={{ fontSize: 12, marginTop: 6 }}>
                Scan/import the `otpauth://` URI with Google Authenticator or
                similar app to generate OTP codes for login.
              </div>
            </div>
          )}
        </div>
      </div>
    );
  }

  function renderChat() {
    const msgs = currentMessages();
    const convId = selectedFriend && convIdForUser(selectedFriend.username);

    const unreadCountByFriend = {};
    Object.entries(messagesByConv).forEach(([cid, list]) => {
      list.forEach((m) => {
        if (!m.isMine && (!m.seen || false)) {
          const friend =
            me && cid === e2ee.conversationIdFor(me.username, m.from)
              ? m.from
              : null;
          if (friend) {
            unreadCountByFriend[friend] =
              (unreadCountByFriend[friend] || 0) + 1;
          }
        }
      });
    });

    return (
      <div style={{ display: "flex", gap: 12, height: "70vh" }}>
        <div
          style={{
            width: 220,
            border: "1px solid #ddd",
            borderRadius: 8,
            padding: 8,
            display: "flex",
            flexDirection: "column"
          }}
        >
          <div
            style={{
              display: "flex",
              justifyContent: "space-between",
              alignItems: "center",
              marginBottom: 8
            }}
          >
            <strong>Contacts</strong>
            <button
              type="button"
              onClick={handleSendFriendRequest}
              style={{ fontSize: 11 }}
            >
              + Add
            </button>
          </div>
          <div
            style={{
              flex: 1,
              overflowY: "auto"
            }}
          >
            {friends.map((f) => {
              const isSel = selectedFriend?.username === f.username;
              const unread = unreadCountByFriend[f.username] || 0;
              const peerInfo = e2ee?.getPeerKeyInfo(f.username);
              return (
                <div
                  key={f.username}
                  onClick={() => {
                    setSelectedFriend(f);
                    markConversationSeen(f.username);
                  }}
                  style={{
                    padding: 6,
                    borderRadius: 4,
                    cursor: "pointer",
                    background: isSel ? "#e3f2fd" : "transparent",
                    marginBottom: 4
                  }}
                >
                  <div style={{ display: "flex", justifyContent: "space-between" }}>
                    <span>{f.username}</span>
                    {unread > 0 && (
                      <span
                        style={{
                          background: "#1976d2",
                          color: "white",
                          borderRadius: 999,
                          padding: "0 6px",
                          fontSize: 11
                        }}
                      >
                        {unread}
                      </span>
                    )}
                  </div>
                  {peerInfo?.changed && (
                    <div style={{ color: "#c62828", fontSize: 11 }}>
                      Warning: identity key changed
                    </div>
                  )}
                </div>
              );
            })}
          </div>
          <div style={{ borderTop: "1px solid #eee", paddingTop: 6 }}>
            <div style={{ fontSize: 11, marginBottom: 4 }}>
              Pending friend requests
            </div>
            <div style={{ maxHeight: 120, overflowY: "auto", fontSize: 12 }}>
              {friendRequests.length === 0 && <div>None</div>}
              {friendRequests.map((r) => (
                <div key={r.id} style={{ marginBottom: 4 }}>
                  <div>
                    {r.fromUsername} → {r.toUsername} ({r.status})
                  </div>
                  {r.status === "pending" && r.toUsername === me.username && (
                    <div>
                      <button
                        type="button"
                        onClick={() =>
                          handleFriendRequestAction(r.id, "accept")
                        }
                        style={{ fontSize: 11, marginRight: 4 }}
                      >
                        Accept
                      </button>
                      <button
                        type="button"
                        onClick={() =>
                          handleFriendRequestAction(r.id, "decline")
                        }
                        style={{ fontSize: 11 }}
                      >
                        Decline
                      </button>
                    </div>
                  )}
                  {r.status === "pending" && r.fromUsername === me.username && (
                    <button
                      type="button"
                      onClick={() =>
                        handleFriendRequestAction(r.id, "cancel")
                      }
                      style={{ fontSize: 11 }}
                    >
                      Cancel
                    </button>
                  )}
                </div>
              ))}
            </div>
          </div>
        </div>

        <div
          style={{
            flex: 1,
            border: "1px solid #ddd",
            borderRadius: 8,
            padding: 8,
            display: "flex",
            flexDirection: "column"
          }}
        >
          <div
            style={{
              display: "flex",
              justifyContent: "space-between",
              alignItems: "center",
              marginBottom: 4
            }}
          >
            <div>
              <strong>
                {selectedFriend ? selectedFriend.username : "Select a contact"}
              </strong>
              {selectedFriend && (
                <span style={{ fontSize: 11, marginLeft: 8, color: "#555" }}>
                  Conv ID: {convId || "-"}
                </span>
              )}
            </div>
            <button type="button" onClick={handleLogout} style={{ fontSize: 11 }}>
              Logout
            </button>
          </div>

          <div
            style={{
              flex: 1,
              overflowY: "auto",
              padding: 4,
              border: "1px solid #eee",
              borderRadius: 4,
              marginBottom: 4,
              background: "#fafafa"
            }}
          >
            {msgs.length === 0 && (
              <div style={{ fontSize: 13, color: "#777" }}>
                {selectedFriend
                  ? "No messages yet. Say hi!"
                  : "Pick a contact to start chatting."}
              </div>
            )}
            {msgs.map((m) => (
              <div
                key={m.id}
                style={{
                  display: "flex",
                  justifyContent: m.isMine ? "flex-end" : "flex-start",
                  marginBottom: 4
                }}
              >
                <div
                  style={{
                    maxWidth: "70%",
                    padding: 6,
                    borderRadius: 8,
                    background: m.isMine ? "#c8e6c9" : "white",
                    fontSize: 13
                  }}
                >
                  <div>{m.text}</div>
                  <div
                    style={{
                      fontSize: 10,
                      marginTop: 2,
                      display: "flex",
                      justifyContent: "space-between",
                      gap: 8
                    }}
                  >
                    <span>
                      {new Date(m.sentAtMs).toLocaleTimeString([], {
                        hour: "2-digit",
                        minute: "2-digit"
                      })}
                    </span>
                    {m.expiresAtMs && (
                      <span>Expires at {new Date(m.expiresAtMs).toLocaleTimeString()}</span>
                    )}
                    {m.isMine && (
                      <span>{m.status === "DELIVERED" ? "Delivered" : "Sent"}</span>
                    )}
                    {!m.isMine && m.peerFingerprintChanged && (
                      <span style={{ color: "#c62828" }}>Key changed</span>
                    )}
                  </div>
                </div>
              </div>
            ))}
          </div>

          <form
            onSubmit={handleSendMessage}
            style={{ display: "flex", gap: 4, alignItems: "center" }}
          >
            <select
              value={ttlMs}
              onChange={(e) => setTtlMs(e.target.value)}
              style={{ fontSize: 12 }}
            >
              {TTL_OPTIONS.map((o) => (
                <option key={o.value} value={o.value}>
                  {o.label}
                </option>
              ))}
            </select>
            <input
              disabled={!selectedFriend}
              placeholder={selectedFriend ? "Type a message..." : "Select a contact first"}
              value={chatInput}
              onChange={(e) => setChatInput(e.target.value)}
              style={{ flex: 1 }}
            />
            <button type="submit" disabled={!selectedFriend}>
              Send
            </button>
          </form>
        </div>
      </div>
    );
  }

  return (
    <div style={{ fontFamily: "system-ui", padding: 24, maxWidth: 1100 }}>
      <h2 style={{ margin: "0 0 4px" }}>COMP3334 Secure IM</h2>
      <div style={{ fontSize: 13, color: "#555", marginBottom: 12 }}>
        End-to-end encrypted 1:1 chat with OTP login, friend requests, timed self-destruct
        messages, and delivery status.
      </div>

      <div style={{ marginBottom: 12 }}>
        <strong>Server health:</strong>{" "}
        {error
          ? `Error: ${error}`
          : health
          ? `OK at ${new Date(health.timeMs).toLocaleTimeString()}`
          : "Loading..."}
      </div>

      {me ? renderChat() : renderAuth()}
    </div>
  );
}

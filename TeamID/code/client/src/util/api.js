export class ApiClient {
  constructor({ baseUrl } = {}) {
    this.baseUrl = baseUrl || "https://localhost:8443";
    this.token = localStorage.getItem("sessionToken") || "";
  }

  setToken(token) {
    this.token = token || "";
    if (this.token) localStorage.setItem("sessionToken", this.token);
    else localStorage.removeItem("sessionToken");
  }

  async request(path, { method = "GET", body } = {}) {
    const headers = { "Content-Type": "application/json" };
    if (this.token) headers.Authorization = `Bearer ${this.token}`;

    const res = await fetch(this.baseUrl + path, {
      method,
      headers,
      body: body ? JSON.stringify(body) : undefined
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok || data?.ok === false) {
      throw new Error(data?.error || `HTTP ${res.status}`);
    }
    return data;
  }

  health() {
    return this.request("/api/health");
  }

  register({ username, password, identityPkB64 }) {
    return this.request("/api/register", {
      method: "POST",
      body: { username, password, identityPkB64 }
    });
  }

  login({ username, password, otp }) {
    return this.request("/api/login", {
      method: "POST",
      body: { username, password, otp }
    });
  }

  me() {
    return this.request("/api/me");
  }

  logout() {
    return this.request("/api/logout", { method: "POST" });
  }

  listFriends() {
    return this.request("/api/friends");
  }

  listFriendRequests() {
    return this.request("/api/friend-requests");
  }

  sendFriendRequest(toUsername) {
    return this.request("/api/friend-requests/send", {
      method: "POST",
      body: { toUsername }
    });
  }

  actOnFriendRequest({ requestId, action }) {
    return this.request("/api/friend-requests/action", {
      method: "POST",
      body: { requestId, action }
    });
  }

  searchUsers(q) {
    const qs = encodeURIComponent(q);
    return this.request(`/api/users/search?q=${qs}`);
  }
}


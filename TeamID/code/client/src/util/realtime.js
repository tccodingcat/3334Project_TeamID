import { io } from "socket.io-client";

export function createSocket({ baseUrl, token, onIncoming }) {
  const socket = io(baseUrl, {
    path: "/socket.io",
    transports: ["websocket"],
    auth: { token }
  });

  socket.on("connect_error", (err) => {
    console.warn("Socket connect error", err?.message || err);
  });

  socket.on("incoming_ciphertext", (payload) => {
    onIncoming?.(payload);
  });

  return socket;
}


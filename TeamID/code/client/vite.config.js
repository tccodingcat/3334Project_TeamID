import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import fs from "node:fs";
import path from "node:path";

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    https: false, // Temporarily disable HTTPS to avoid Node.js v22 compatibility issues
    host: true
  }
});


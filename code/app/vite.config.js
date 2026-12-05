import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// In development the UI proxies /api to the running stack (docker compose up) on port 80.
const target = process.env.VITE_API_PROXY || "http://localhost";

export default defineConfig({
  plugins: [react()],
  base: "./",
  server: { port: 5173, proxy: { "/api": { target, changeOrigin: true, ws: true } } },
  build: { outDir: "dist", sourcemap: false },
});

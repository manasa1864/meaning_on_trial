import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

// Plain Vite build. The Python server (../ui_server.py) serves the result from dist/.
// During development, `npm run dev` proxies /api to the running Python server.
export default defineConfig({
  plugins: [react(), tailwindcss()],
  build: { sourcemap: false },
  server: { port: 5173, proxy: { "/api": "http://127.0.0.1:8765" } },
});

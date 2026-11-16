import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

// The one thing needed from Node's globals; not worth its whole type package.
declare const process: { env: Record<string, string | undefined> };

// `npm run dev` serves the console and passes the API on to a server
// started separately (PILOTTREE_DEV_API, default http://localhost:8080).
const api = process.env.PILOTTREE_DEV_API ?? "http://localhost:8080";

export default defineConfig({
  plugins: [react()],
  build: { outDir: "dist", sourcemap: false },
  server: {
    host: true,
    proxy: { "/api": api, "/healthz": api, "/readyz": api },
  },
});

import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

// The QoreChain testnet REST and EVM RPC endpoints the app reads answer CORS requests directly.
// The template's REST proxy stays for tools that need other routes: /lcd-testnet and /lcd-mainnet
// are forwarded to each network's REST endpoint by the dev (and preview) server.
const rest = (target: string) => ({
  target,
  changeOrigin: true,
  rewrite: (p: string) => p.replace(/^\/lcd-(testnet|mainnet)/, ""),
});
const proxy = {
  "/lcd-testnet": rest("https://api-testnet.qore.host"),
  "/lcd-mainnet": rest("https://api.qore.host"),
};

export default defineConfig({
  plugins: [react()],
  server: { port: 5173, proxy },
  preview: { proxy },
  worker: { format: "es" },
  build: { target: "es2021", chunkSizeWarningLimit: 1600 },
});

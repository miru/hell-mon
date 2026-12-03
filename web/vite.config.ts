import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

// 開発中は `npm run dev` の画面から、手元で動かした `hell-mon serve` の API を呼ぶ
export default defineConfig({
  plugins: [react()],
  server: {
    proxy: { "/api": { target: "http://127.0.0.1:8317", changeOrigin: false } },
  },
  build: { chunkSizeWarningLimit: 1200 },
});

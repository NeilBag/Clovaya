import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig({
  plugins: [react()],
  clearScreen: false,
  server: {
    port: 1420,
    strictPort: true,
    host: "127.0.0.1",
    watch: {
      // The Rust build output churns constantly; watching it costs thousands of
      // file handles and produces EBUSY noise. Tauri's own watcher handles Rust.
      ignored: ["**/target/**"],
    },
  },
  optimizeDeps: {
    // The app's import surface is small and fully known. Declaring it lets the
    // explicit optimizer bundle these entries directly at startup — no import
    // crawl, which previously held the first page load hostage for up to two
    // minutes on slow disks while the scanner walked node_modules.
    include: [
      "react",
      "react-dom",
      "react-dom/client",
      "react/jsx-dev-runtime",
      "react/jsx-runtime",
      "@tauri-apps/api/core",
      "@tauri-apps/api/event",
    ],
    noDiscovery: true,
  },
  envPrefix: ["VITE_", "TAURI_"],
  build: {
    target: "es2022",
    sourcemap: false,
  },
});

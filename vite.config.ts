import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import path from "path";
import { retiredAddresses } from "./frontend/retired-addresses.ts";

export default defineConfig({
  plugins: [react(), retiredAddresses()],
  resolve: {
    alias: {
      "@": path.resolve(__dirname, "frontend", "src"),
    },
  },
  root: path.resolve(__dirname, "frontend"),
  build: {
    outDir: path.resolve(__dirname, "dist"),
    emptyOutDir: true,
  },
  server: {
    port: 3000,
    proxy: {
      "/api": {
        target: "http://localhost:8000",
        changeOrigin: true,
      },
    },
  },
});
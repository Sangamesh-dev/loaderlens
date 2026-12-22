import preact from "@preact/preset-vite";
import { defineConfig } from "vite";

// Site build (the Pyodide demo). Unlike the single-file report build, this emits normal multi-file
// output so the Web Worker and the font assets stay separate same-origin files (keeps the CSP to
// 'self' plus the pinned CDN). build_site.py copies dist-live/ into site/dist/.
export default defineConfig({
  base: "./",
  build: {
    outDir: "dist-live",
    emptyOutDir: true,
    target: "es2020",
    rollupOptions: { input: "live.html" },
  },
  worker: { format: "es" },
  plugins: [preact()],
});

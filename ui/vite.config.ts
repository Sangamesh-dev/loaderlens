import { defineConfig } from "vitest/config";
import preact from "@preact/preset-vite";
import { viteSingleFile } from "vite-plugin-singlefile";

// Build one self-contained HTML file: JS + CSS + fonts inlined (fonts become data: URIs,
// so the report loads nothing from the network). See SECURITY notes in the report template.
export default defineConfig({
  plugins: [preact(), viteSingleFile()],
  build: {
    assetsInlineLimit: 100 * 1024 * 1024, // inline every asset (fonts included): no network refs
    cssCodeSplit: false,
    chunkSizeWarningLimit: 4096,
    target: "es2020",
  },
  test: {
    environment: "jsdom",
    globals: true,
  },
});

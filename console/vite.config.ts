import tailwindcss from "@tailwindcss/vite";
import { defineConfig } from "vite";
import solid from "vite-plugin-solid";

// Served by pyled under /console (crates/pyle-proxy/src/console). `bun run
// dev` serves the page alone and sends the API calls to a local pyled.
export default defineConfig({
  plugins: [solid(), tailwindcss()],
  base: "/console/",
  build: {
    outDir: "dist",
    // The page is served with a policy that refuses inline scripts.
    modulePreload: { polyfill: false },
  },
  server: {
    proxy: {
      "/api": "http://localhost:8080",
    },
  },
});

import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig({
  plugins: [react()],
  build: {
    rollupOptions: {
      output: {
        manualChunks(id) {
          if (
            id.includes("/node_modules/victory-vendor/") ||
            /\/node_modules\/d3-[^/]+\//.test(id)
          ) return "chart-utils";
          if (id.includes("/node_modules/recharts/")) return "charts";
          if (id.includes("/node_modules/lucide-react/")) return "icons";
          if (id.includes("/node_modules/@supabase/")) return "supabase";
        },
      },
    },
  },
});

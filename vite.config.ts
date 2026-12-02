import { defineConfig } from "vite-plus";
import { lint, fmt } from "@saeris/configs";

export default defineConfig({
  lint,
  // The lexicons are the reference host's copies, kept as they are.
  fmt: {
    ...fmt,
    ignorePatterns: [...(fmt.ignorePatterns ?? []), "lexicons/**"]
  },
  // ── Testing (Vitest) ────────────────────────────────────────────────
  test: {
    include: ["**/*.{test,spec}.ts"],
    exclude: ["**/node_modules/**", "**/dist/**"],
    environment: "node"
  }
});

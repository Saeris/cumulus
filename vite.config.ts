import { defineConfig } from "vite-plus";
import { lint, fmt } from "@saeris/configs";

export default defineConfig({
  lint,
  // The lexicons are the reference host's copies, and spec/upstream the spec repository's files, kept as they are; the lock is the sync script's.
  fmt: {
    ...fmt,
    ignorePatterns: [
      ...(fmt.ignorePatterns ?? []),
      "lexicons/**",
      "spec/upstream/**",
      "spec/spec.lock.json"
    ]
  },
  // ── Testing (Vitest) ────────────────────────────────────────────────
  test: {
    include: ["**/*.{test,spec}.ts"],
    exclude: ["**/node_modules/**", "**/dist/**"],
    environment: "node",
    // Builds the Worker once per run, as `yarn build` does, for the tests that run the bundle as a sandbox's group host.
    globalSetup: ["src/__tests__/build.ts"]
  }
});

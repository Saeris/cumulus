import { defineConfig } from "vite-plus";
import { lint, fmt } from "@saeris/configs";

export default defineConfig({
  // The reference host's example apps are its files, run as they are, not cumulus's code.
  lint: {
    ...lint,
    ignorePatterns: [...(lint.ignorePatterns ?? []), "examples/upstream/**"]
  },
  // The lexicons are the reference host's copies, spec/upstream the spec repository's files and examples/upstream the reference's example apps, kept as they are; the locks are the sync script's.
  fmt: {
    ...fmt,
    ignorePatterns: [
      ...(fmt.ignorePatterns ?? []),
      "lexicons/**",
      "spec/upstream/**",
      "spec/spec.lock.json",
      "examples/upstream/**",
      "examples/examples.lock.json"
    ]
  },
  // ── Testing (Vitest) ────────────────────────────────────────────────
  test: {
    // The examples' end-to-end runs (`e2e/`), slow and browser-driven, only when asked: `yarn test:examples` runs them alone, `yarn test:all` with the rest.
    include: {
      only: ["e2e/**/*.e2e.ts"],
      also: ["**/*.{test,spec}.ts", "e2e/**/*.e2e.ts"]
    }[process.env["CUMULUS_EXAMPLES"] ?? ""] ?? ["**/*.{test,spec}.ts"],
    exclude: ["**/node_modules/**", "**/dist/**"],
    environment: "node",
    // Builds the Worker once per run, as `yarn build` does, for the tests that run the bundle as a sandbox's group host.
    globalSetup: ["src/__tests__/build.ts"]
  }
});

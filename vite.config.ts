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
    // Nearly every hook here starts or stops a sandbox: Workers on workerd, a reference PDS in a process of its own, sometimes a browser and a console. That is seconds of real work (the reference PDS alone takes about four to load, and far longer on a machine that is busy), and Vitest's ten-second default failed runs in which every test had passed, on a hook still stopping things. A hook that hangs still fails, a minute in.
    hookTimeout: 60_000,
    // Builds the Worker once per run, as `yarn build` does, for the tests that run the bundle as a sandbox's group host.
    globalSetup: ["src/__tests__/build.ts"],
    // A failing test brings the sandbox's evidence of what went wrong while it ran.
    setupFiles: ["src/__tests__/evidence.ts"]
  }
});

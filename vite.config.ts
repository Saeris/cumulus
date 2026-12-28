import { defineConfig } from "vite-plus";
import { lint, fmt } from "@saeris/configs";

export default defineConfig({
  // The reference host's example apps are its files, run as they are, not cumulus's code.
  lint: {
    ...lint,
    ignorePatterns: [...(lint.ignorePatterns ?? []), "examples/upstream/**"],
    overrides: [
      ...(lint.overrides ?? []),
      // `src/core` is the org.atgrp logic that runs anywhere: it imports only itself, runtime-neutral packages and the spec's own files, never the Worker, its storage, its HTTP or the network (docs/architecture.md).
      {
        files: ["src/core/**"],
        rules: {
          "no-restricted-imports": [
            "error",
            {
              patterns: [
                {
                  group: ["../*", "!../../spec/upstream/**"],
                  message:
                    "src/core imports only src/core and the spec's own files (spec/upstream)"
                },
                {
                  regex:
                    "^(?:cloudflare:|node:|hono(?:/|$)|wrangler$|miniflare$|@cloudflare/)",
                  message: "src/core runs anywhere: no Workers, Node or Hono"
                }
              ]
            }
          ],
          "no-restricted-globals": [
            "error",
            {
              globals: [
                { name: "fetch", message: "src/core reaches no network" }
              ],
              checkGlobalObject: true
            }
          ]
        }
      }
    ]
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
  // ── The package (tsdown) ────────────────────────────────────────────
  // What a host's own project has of Cumulus: the Worker, which `cf build` bundles there; what describes it (`cloudflare.config.ts`); and the command, as JavaScript, as Node runs no TypeScript in node_modules.
  pack: {
    entry: {
      index: "src/index.ts",
      config: "scripts/worker-config.ts",
      cumulus: "scripts/cumulus.ts"
    },
    clean: true,
    format: ["esm"],
    dts: { sourcemap: false },
    outDir: "./dist",
    // The runtime's own module, which no package has, is left to it. Nothing from node_modules is taken into the bundle: what is used belongs in `dependencies`, and packing fails where it isn't there.
    deps: { neverBundle: [/^cloudflare:/u], onlyBundle: [] }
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

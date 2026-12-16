import {cloudflareTest} from "@cloudflare/vitest-pool-workers";
import {defineConfig} from "vitest/config";

export default defineConfig({
  plugins: [
    cloudflareTest({
      wrangler: {
        configPath: "./wrangler.example.jsonc"
      },
      miniflare: {
        compatibilityDate: "2026-08-15",
        compatibilityFlags: ["nodejs_compat"],
        bindings: {
          PEPPER_EXAMPLE_APP_V1: "test-pepper-example-app-v1-32bytes!!",
          PEPPER_ANOTHER_APP_V1: "test-pepper-another-app-v1-32bytes!!"
        }
      }
    })
  ],
  test: {
    globals: true,
    isolate: true,
    include: ["tests/**/*.test.ts"]
  }
});

import {cloudflareTest} from "@cloudflare/vitest-pool-workers";
import {defineConfig} from "vitest/config";

// Run the tests in workerd so Web Crypto matches deployed Workers,
// including crypto.subtle.timingSafeEqual.
export default defineConfig({
  plugins: [
    cloudflareTest({
      miniflare: {
        compatibilityDate: "2026-08-15",
        compatibilityFlags: ["nodejs_compat"]
      }
    })
  ],
  test: {
    include: ["tests/**/*.test.ts"]
  }
});

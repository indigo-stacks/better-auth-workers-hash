import {
  BasePasswordHasher,
  type AppHasherConfig
} from "@indigo-stacks/better-auth-workers-hash/worker";

export type {
  AppHasherConfig,
  PasswordHasherRpc
} from "@indigo-stacks/better-auth-workers-hash/worker";
export type {
  Argon2Profile,
  OwaspProfileName
} from "@indigo-stacks/better-auth-workers-hash/worker";

export interface Env {
  /**
   * Pepper secrets are set via `wrangler secret put` (never committed).
   * Add one secret per app and version, e.g. PEPPER_EXAMPLE_APP_V1.
   * When rotating, add PEPPER_EXAMPLE_APP_V2 and bump activePepperVersion
   * while keeping V1 until existing hashes have rehashed on login.
   */
  PEPPER_EXAMPLE_APP_V1?: string;
  PEPPER_ANOTHER_APP_V1?: string;
}

/**
 * Example RPC entrypoint for a consuming app.
 *
 * Bind to this entrypoint from the app's wrangler.jsonc:
 * {
 *   "services": [
 *     {
 *       "binding": "PASSWORD_HASHER",
 *       "service": "password-hasher",
 *       "entrypoint": "ExampleAppHasher"
 *     }
 *   ]
 * }
 */
export class ExampleAppHasher extends BasePasswordHasher<Env> {
  protected getConfig(): AppHasherConfig {
    return {
      app: "example-app",
      activePepperVersion: 1,
      peppers: {
        1: this.env.PEPPER_EXAMPLE_APP_V1
      }
    };
  }
}

/**
 * Second example entrypoint demonstrating pepper isolation between apps.
 * Replace or add entrypoints for your own applications before deploying.
 */
export class AnotherAppHasher extends BasePasswordHasher<Env> {
  protected getConfig(): AppHasherConfig {
    return {
      app: "another-app",
      activePepperVersion: 1,
      peppers: {
        1: this.env.PEPPER_ANOTHER_APP_V1
      }
    };
  }
}

export default {
  fetch(): Response {
    return new Response("Not Found", {status: 404});
  }
} satisfies ExportedHandler<Env>;

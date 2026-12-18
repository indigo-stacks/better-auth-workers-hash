# Hasher Worker

Shared Argon2id password-hashing Cloudflare Worker for Indigo Stack applications, exposed exclusively over [Cloudflare Workers RPC](https://developers.cloudflare.com/workers/runtime-apis/rpc/) (`WorkerEntrypoint`) with per-app peppers stored as Worker secrets.

## Architecture

- **One deployment per Cloudflare account**, shared by multiple apps via service bindings.
- **One `WorkerEntrypoint` class per app** (for example `ExampleAppHasher`, `AnotherAppHasher`). Each consuming app selects its entrypoint in `wrangler.jsonc` (`"entrypoint": "ExampleAppHasher"`). The binding configuration — never a runtime argument — determines which pepper secret is used, so a compromised app cannot request another app's pepper.
- **Per-app peppers** stored only as Worker secrets on this Worker, never in consuming apps or databases. Peppers are passed into Argon2id's native RFC 9106 `secret` (`K`) input.
- **No public HTTP route:** `workers_dev: false`, no `routes`, and the default `fetch` handler always returns `404`.
- **Stored format:** versioned pepper prefix plus a standard PHC string:
  ```text
  p1:$argon2id$v=19$m=19456,t=2,p=1$<base64-salt>$<base64-hash>
  ```
  - Default profile: **19 MiB (`m=19456`), `t=2`, `p=1`**, 16-byte random salt, 32-byte digest (OWASP minimum).
  - `p1:` records the pepper version so both peppers and Argon2id parameters can rotate with transparent rehash-on-login via `needsRehash()`.
- **Pre-compiled Wasm with single-instance reuse:** Static `argon2.wasm` and `blake2b.wasm` modules (extracted from `hash-wasm@4.13.0`, MIT licensed) are instantiated once per isolate and run synchronously without `await` points, keeping peak Wasm memory at one hash buffer (~19.2 MiB for the default profile) regardless of concurrent requests.

> **Why not call `hash-wasm` directly?**
> Inspecting `hash-wasm@4.13.0` (`dist/index.esm.js`) and running it in `workerd` showed two blockers for Cloudflare Workers:
>
> 1. `hash-wasm` embeds base64 Wasm and calls `WebAssembly.compile()` at runtime, which Cloudflare Workers forbids (`CompileError: WebAssembly.compile(): Wasm code generation disallowed by embedder`).
> 2. `argon2Internal()` creates a brand-new `WebAssembly.Instance` and linear memory on every call and awaits `hashFunc()` microtasks between `setMemorySize()` and `calculate()`, allowing concurrent calls in one isolate to allocate overlapping 19/46 MiB memories.
>
> The package owns the runtime and Wasm binaries. Extracting `argon2.wasm` and `blake2b.wasm` as static `WebAssembly.Module` imports (`scripts/extract-wasm.mjs`) and executing Argon2id synchronously on a single reused instance per isolate eliminates both issues while remaining byte-for-byte compatible with RFC 9106 and `hash-wasm`.

## Requirements

- **Cloudflare Workers Paid plan.** The Workers Free plan has a 10 ms CPU limit, which is too low for Argon2id.
- Node.js `>= 22.13.0` and `pnpm`.

## Local Development & Tests

Run the commands in this file from the `worker/` directory unless noted. Run `pnpm install` once from the repository root.

```bash
pnpm --filter @indigo-stacks/better-auth-workers-hash build   # build the shared runtime and copy its Wasm modules
pnpm check          # TypeScript type check
pnpm wasm:check     # Verify the package Wasm modules match hash-wasm@4.13.0 byte for byte
pnpm test:run       # Run unit + workerd RPC entrypoint tests (vitest + @cloudflare/vitest-pool-workers)
```

For local `wrangler dev`, copy `.dev.vars.example` to `.dev.vars` (gitignored) and fill in local-only placeholder secrets.

## Deploy your own hasher from a private repo

Requires **Workers Paid**. Keep app-specific entrypoints and Wrangler configuration
in your private repo, not in this public repository. The `./worker` export includes
the runtime and its static Wasm modules. The main client export does not import
this runtime or Wasm.

Install the package and Wrangler in the private hasher project:

```bash
pnpm add @indigo-stacks/better-auth-workers-hash@^0.2.0
pnpm add -D wrangler typescript @cloudflare/workers-types
```

Create `src/index.ts`:

```ts
import {
  BasePasswordHasher,
  type AppHasherConfig
} from "@indigo-stacks/better-auth-workers-hash/worker";

interface Env {
  PEPPER_MY_APP_V1?: string;
}

export class MyAppHasher extends BasePasswordHasher<Env> {
  protected getConfig(): AppHasherConfig {
    return {
      app: "my-app",
      activePepperVersion: 1,
      peppers: {1: this.env.PEPPER_MY_APP_V1}
    };
  }
}

export default {
  fetch() {
    return new Response("Not found", {status: 404});
  }
};
```

Create `wrangler.jsonc` in the same project:

```jsonc
{
  "$schema": "node_modules/wrangler/config-schema.json",
  "name": "password-hasher",
  "main": "src/index.ts",
  "compatibility_date": "2026-08-15",
  "compatibility_flags": ["nodejs_compat"],
  "workers_dev": false,
  "preview_urls": false,
  "routes": []
}
```

Wrangler bundles the package's `*.wasm` imports as CompiledWasm modules. No custom
Wasm loader or runtime compilation is needed. Keep public routes disabled.

### Back up peppers before deployment

**A lost pepper makes all hashes created with it permanently unverifiable.**
Affected users must reset their passwords.

1. Generate a pepper with `openssl rand -base64 32`.
2. Before uploading or deploying, save it in your team password manager with the
   app name, Worker secret name, pepper version, creation date, and Cloudflare
   account / Worker name.
3. Upload the same value to the hasher Worker only, then deploy from the private
   project:
   ```bash
   pnpm wrangler secret put PEPPER_MY_APP_V1
   pnpm wrangler deploy
   ```
4. Never copy peppers to consuming apps, CI logs, or Git history.
5. For rotation, generate and back up a new pepper first. Upload it as
   `PEPPER_MY_APP_V2`, retain version `1` in `peppers`, add version `2`, and set
   `activePepperVersion: 2`. Old hashes still verify; `needsRehash()` requests an
   upgrade on sign-in. Remove the old version and Worker secret only after all
   active users migrate, or after intentionally invalidating remaining old
   credentials. Keep the old backup archived under your retention policy.

In the consuming app's `wrangler.jsonc`, bind the exported class:

```jsonc
{
  "services": [
    {
      "binding": "PASSWORD_HASHER",
      "service": "password-hasher",
      "entrypoint": "MyAppHasher"
    }
  ]
}
```

Then use `createPasswordHasher({binding: env.PASSWORD_HASHER})` from the main
package entry in the consuming app. Only the hasher Worker needs pepper secrets.

The `./worker` entry also exports `AppHasherConfig`, `PasswordHasherRpc`,
`Argon2Profile`, `OwaspProfileName`, `DEFAULT_ARGON2_PROFILE`, and `OWASP_PROFILES`,
plus the low-level hashing, PHC, and Wasm memory helpers used by the example load
test. It runs only in the Cloudflare Workers runtime.

## Adding an App Entrypoint

For public examples only, declare the pepper secret on `Env` and export a
`BasePasswordHasher<Env>` subclass in `src/index.ts`. Keep real private app
entrypoints in a private repo as described above:

```ts
import {
  BasePasswordHasher,
  type AppHasherConfig
} from "@indigo-stacks/better-auth-workers-hash/worker";

export interface Env {
  PEPPER_MY_APP_V1?: string;
}

export class MyAppHasher extends BasePasswordHasher<Env> {
  protected getConfig(): AppHasherConfig {
    return {
      app: "my-app",
      activePepperVersion: 1,
      peppers: {
        1: this.env.PEPPER_MY_APP_V1
      }
    };
  }
}
```

2. Bind the entrypoint from the consuming app's `wrangler.jsonc`:

```jsonc
{
  "services": [
    {
      "binding": "PASSWORD_HASHER",
      "service": "password-hasher",
      "entrypoint": "MyAppHasher"
    }
  ]
}
```

3. Call RPC methods (`hash`, `verify`, `needsRehash`) from the consuming app:

```ts
const storedHash = await env.PASSWORD_HASHER.hash(password);

// On sign-in:
const valid = await env.PASSWORD_HASHER.verify(password, storedHash);
if (valid && (await env.PASSWORD_HASHER.needsRehash(storedHash))) {
  const upgraded = await env.PASSWORD_HASHER.hash(password);
  // Save `upgraded` back to the user's credential record.
}
```

## Deploying

1. Create your local Wrangler config from the example (do not commit account IDs or private app names to an OSS repo):

```bash
cp wrangler.example.jsonc wrangler.jsonc
```

2. Generate and back up each app's pepper **before** uploading it to Cloudflare (see [Pepper Backup & Rotation](#pepper-backup--rotation)).
3. Upload secrets and deploy:

```bash
pnpm wrangler secret put PEPPER_EXAMPLE_APP_V1
pnpm wrangler deploy
```

4. Confirm `workers_dev` remains `false` and no routes are attached.

## Pepper Backup & Rotation

> **Critical:** A lost pepper makes every Argon2id hash created with that pepper permanently unverifiable (all affected users must reset their passwords). Back up every pepper in your password manager **before** deploying or uploading it as a Worker secret.

### Generating and backing up a new pepper

```bash
openssl rand -base64 32
```

1. Store the generated value in your team password manager with:
   - App name and Worker secret name (for example `PEPPER_EXAMPLE_APP_V1`)
   - Pepper version (`v1`) and creation date
   - Cloudflare account / Worker name (`password-hasher`)
2. Upload the same value to the hasher Worker only:
   ```bash
   pnpm wrangler secret put PEPPER_EXAMPLE_APP_V1
   ```
3. Never copy peppers into consuming apps, `.env` files in CI logs, or Git history.

### Rotating a pepper without downtime

1. Generate a new 32-byte random pepper (`openssl rand -base64 32`) and save it in your password manager as `PEPPER_EXAMPLE_APP_V2`.
2. Upload the new secret without touching `V1`:
   ```bash
   pnpm wrangler secret put PEPPER_EXAMPLE_APP_V2
   ```
3. Update the app's entrypoint in `src/index.ts` to keep `1` and set `activePepperVersion: 2`:
   ```ts
   return {
     app: "example-app",
     activePepperVersion: 2,
     peppers: {
       1: this.env.PEPPER_EXAMPLE_APP_V1,
       2: this.env.PEPPER_EXAMPLE_APP_V2
     }
   };
   ```
4. Deploy `password-hasher`. Existing `p1:` hashes continue verifying, `needsRehash()` returns `true` for them, and successful logins rehash to `p2:`.
5. Only after all active users have migrated (or you intentionally invalidate remaining `p1:` credentials), remove `1` from `peppers` and delete `PEPPER_EXAMPLE_APP_V1` from Cloudflare while keeping the backup record archived per your retention policy.

## Memory & Load Test (Workers Paid)

Before adopting the hasher in production apps, validate real isolate memory and CPU time on a deployed Workers Paid test Worker (`src/loadtest-worker.ts`). Local `wrangler dev` does **not** enforce the 128 MB isolate memory limit or Workers Paid CPU limits.

### Local dry run (script verification only)

```bash
# Terminal 1
pnpm wrangler dev --config wrangler.loadtest.example.jsonc --ip 127.0.0.1 --port 8788 \
  --var LOADTEST_TOKEN:local-dev-token-123456 \
  --var LOADTEST_PEPPER_V1:local-dev-pepper-secret-at-least-32-bytes

# Terminal 2
LOADTEST_TOKEN=local-dev-token-123456 pnpm loadtest -- --url http://127.0.0.1:8788
```

### Deployed Workers Paid test

1. Copy `wrangler.loadtest.example.jsonc` to `wrangler.loadtest.jsonc` (gitignored).
2. Set temporary secrets for the load-test Worker:
   ```bash
   pnpm wrangler secret put LOADTEST_TOKEN --config wrangler.loadtest.jsonc
   pnpm wrangler secret put LOADTEST_PEPPER_V1 --config wrangler.loadtest.jsonc
   ```
3. Deploy the temporary load-test Worker (requires Workers Paid):
   ```bash
   pnpm wrangler deploy --config wrangler.loadtest.jsonc
   ```
4. In terminal 1, capture per-request CPU time via `wrangler tail`:
   ```bash
   pnpm wrangler tail --config wrangler.loadtest.jsonc --format json > /tmp/loadtest-tail.jsonl
   ```
5. In terminal 2, send 1, 5, 10, and 20 parallel `verify()` calls for 19 MiB/t=2 and 46 MiB/t=1:
   ```bash
   LOADTEST_TOKEN=<your-token> node scripts/load-test.mjs \
     --url https://<your-loadtest-worker>.workers.dev \
     --profiles 19mib,46mib \
     --concurrencies 1,5,10,20 \
     --json /tmp/loadtest-report.json
   ```
6. Stop `wrangler tail` (`Ctrl+C`) and inspect CPU stats from Workers Observability / Analytics or pass `--tail-log /tmp/loadtest-tail.jsonl`.
7. **Decision rule:**
   - **No Error 1102 at 20 parallel and CPU below ~150 ms:** continue on Workers Paid with `19 MiB, t=2, p=1`.
   - **Error 1102 at 46 MiB only:** use `19 MiB, t=2, p=1`.
   - **Error 1102 at 19 MiB (or CPU well above ~150 ms):** test `--profiles 12mib` (`12 MiB, t=3, p=1`), evaluate another implementation, or move the same RPC interface into a Cloudflare Container.
8. **Delete the temporary load-test Worker** once results are recorded:
   ```bash
   pnpm wrangler delete --config wrangler.loadtest.jsonc
   ```

## License

MIT. See [LICENSE](../LICENSE) and the [Wasm NOTICE](../packages/better-auth-workers-hash/src/worker/wasm/NOTICE).

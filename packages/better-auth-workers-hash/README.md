# `@indigo-stacks/better-auth-workers-hash`

Cloudflare Workers-safe password hashing and verification for [Better Auth](https://www.better-auth.com/).

Uses the Web Crypto API (`PBKDF2-HMAC-SHA512` at `100,000` iterations by default) instead of Better Auth's pure-JS `scrypt` fallback, while continuing to verify existing hashes and optionally upgrading them on sign-in.

## Features

- **PBKDF2-HMAC-SHA512 default** through Web Crypto (`$pbkdf2-sha512$100000$<saltHex>$<hashHex>`), staying at the Cloudflare Workers PBKDF2 iteration ceiling (`100,000`).
- **Prefix-based verification** across formats:
  - `$pbkdf2-sha512$<iterations>$<saltHex>$<hashHex>` — current default (iteration count read from the hash)
  - `$pbkdf2$<iterations>$<saltHex>$<hashHex>` — legacy PBKDF2-HMAC-SHA256 (iteration count read from the hash)
  - `<saltHex>:<keyHex>` — legacy Better Auth `scrypt`, delegated to `better-auth/crypto`
  - `p<version>:$argon2id$…` — delegated to an optional Worker RPC `binding` (the [hasher Worker](../../worker) in this repository)
- **Optional rehash-on-login** via an `onRehash` callback whenever a user signs in with an outdated hash format or iteration count.
- **Constant-time digest comparison** using Cloudflare Workers' native `crypto.subtle.timingSafeEqual` (with a full-length XOR fallback on standard Web Crypto runtimes).
- **Safe failure on malformed hashes**: `verify()` returns `false` without throwing.

## Installation

```bash
pnpm add @indigo-stacks/better-auth-workers-hash
# or
npm install @indigo-stacks/better-auth-workers-hash
```

Requires `better-auth` (`^1.0.0`) as a peer dependency for legacy `scrypt` verification.

## Usage with Better Auth

```ts
import {betterAuth} from "better-auth";
import {and, eq} from "drizzle-orm";
import {createPasswordHasher} from "@indigo-stacks/better-auth-workers-hash";
import {account} from "./db/schema";

export function createAuth(env: Env) {
  const db = createDrizzle(env.DB);
  const passwordHasher = createPasswordHasher({
    // Optional: delegate new hashes and Argon2id verification to the hasher Worker
    // binding: env.PASSWORD_HASHER,

    // Optional: upgrade legacy hashes to the active format on successful verification
    onRehash: async ({oldHash, newHash}) => {
      await db
        .update(account)
        .set({password: newHash, updatedAt: new Date()})
        .where(
          and(
            eq(account.providerId, "credential"),
            eq(account.password, oldHash)
          )
        );
    }
  });

  return betterAuth({
    // ...
    emailAndPassword: {
      enabled: true,
      password: passwordHasher
    }
  });
}
```

### Why `onRehash` matches on `oldHash`

Better Auth's `emailAndPassword.password.verify` hook only receives `{ hash, password }` — not the user or account ID. Because every stored hash includes a random 128-bit salt, `oldHash` uniquely identifies the row in the `account` table.

Errors thrown while generating or persisting a rehashed password are caught so a transient database error never blocks a valid sign-in. Pass `onRehashError` to log or report those failures.

## API

### `createPasswordHasher(options?)`

Returns `{ hash, verify }` matching Better Auth's `emailAndPassword.password` option.

| Option          | Type                                                                                                 | Default  | Description                                                                                                                                                                                   |
| --------------- | ---------------------------------------------------------------------------------------------------- | -------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `binding`       | `PasswordHasherBinding`: `hash(password)`, `verify(password, storedHash)`, `needsRehash(storedHash)` | —        | Optional RPC service binding to the [hasher Worker](../../worker). When set, `hash()`, Argon2id verification, and Argon2id rehash checks (pepper rotation, parameter changes) delegate to it. |
| `iterations`    | `number`                                                                                             | `100000` | PBKDF2-HMAC-SHA512 iteration count when `binding` is omitted. Must be an integer in `1..100000` or a `RangeError` is thrown.                                                                  |
| `onRehash`      | `(event: { oldHash: string; newHash: string }) => void \| Promise<void>`                             | —        | Called after `verify()` succeeds against an outdated hash.                                                                                                                                    |
| `onRehashError` | `(error: unknown, oldHash: string) => void`                                                          | —        | Called if rehashing or `onRehash` throws.                                                                                                                                                     |

### Additional Exports

- `WORKERS_PBKDF2_MAX_ITERATIONS` (`100_000`) — maximum PBKDF2 iteration count accepted by deployed Cloudflare Workers.
- `PBKDF2_SHA512_ITERATIONS` (`100_000`) — default PBKDF2-HMAC-SHA512 iteration count.
- `PBKDF2_SHA512_PREFIX`, `PBKDF2_SHA256_PREFIX` — PBKDF2 hash format prefixes.
- `isBindingHash(hash)`, `BINDING_HASH_RE` — detect `p<version>:$argon2id$…` hashes from the hasher Worker.
- `needsRehash(hash, options?)` — resolves to `true` when `hash` does not match the active target format and parameters. With a `binding`, Argon2id hashes are checked by `binding.needsRehash()`.
- `constantTimeEqual(a, b)` — constant-time `Uint8Array` comparison (`crypto.subtle.timingSafeEqual` on Workers, full-length XOR fallback elsewhere).

## Cloudflare Workers Limits and CPU Budget

- **100,000 iteration hard cap**: Deployed Cloudflare Workers throw `NotSupportedError` for PBKDF2 counts above `100,000` on both Free and Paid plans. Local runtimes (`wrangler dev`, `workerd`, Node.js) do **not** enforce this limit, so `createPasswordHasher()` rejects counts above `100,000` upfront.
- **Workers Free plan (10 ms CPU limit)**: Measure sign-up and sign-in CPU percentiles on a deployed Worker when running on the Free plan. PBKDF2-HMAC-SHA512 at `100,000` iterations (and especially a single-login rehash that runs both verification and a new hash) may exceed the 10 ms Free CPU budget and require **Workers Paid** or a lower `iterations` count (for example `50_000`). Note that `100,000` is already below OWASP's PBKDF2-HMAC-SHA512 recommendation (`220,000`), so prefer Workers Paid (or an Argon2id `binding`) over lowering iterations when possible.

## Development

```bash
pnpm --filter @indigo-stacks/better-auth-workers-hash check
pnpm --filter @indigo-stacks/better-auth-workers-hash build
```

## License

MIT. See [LICENSE](LICENSE). This package is MIT even though the rest of this repository is AGPL-3.0-only.
